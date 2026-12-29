"""Semantic AST Analyzer with Command Classification, Network Destination Classes, and Reachability.

Implements Fix B, C, D:
- Command Execution Semantics: differentiates FIXED_EXECUTABLE+DYNAMIC_SAFE_ARGV vs SHELL_TRUE / concatenated shell strings
- Destination Classification: LOOPBACK, LOCAL_SERVICE, INTERNAL, FIXED_EXTERNAL, USER_CONTROLLED_EXTERNAL
- Separate Action Semantics: finding_type, requested_tool, actual_tool_action, policy_decision
"""
import ast
import re
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from typing import List, Dict, Any, Optional, Set, Tuple

from firewall.finding import (
    SecurityFinding,
    FindingVerdict,
    FindingSeverity,
    AttackerControl,
    ReachabilityState,
    ExploitabilityState,
    SourceLocation,
    SinkLocation,
    generate_finding_id,
    generate_root_cause_id,
)
from firewall.artifact import ArtifactMetadata, ArtifactType, ExecutionContext

class CommandClassification(str, Enum):
    FIXED_EXECUTABLE_FIXED_ARGV = "FIXED_EXECUTABLE_FIXED_ARGV"
    FIXED_EXECUTABLE_DYNAMIC_SAFE_ARGV = "FIXED_EXECUTABLE_DYNAMIC_SAFE_ARGV"
    DYNAMIC_EXECUTABLE = "DYNAMIC_EXECUTABLE"
    USER_CONTROLLED_ARGV = "USER_CONTROLLED_ARGV"
    USER_CONTROLLED_SHELL_STRING = "USER_CONTROLLED_SHELL_STRING"
    SHELL_TRUE = "SHELL_TRUE"
    INDIRECT_COMMAND_CONSTRUCTION = "INDIRECT_COMMAND_CONSTRUCTION"
    UNKNOWN = "UNKNOWN"

class DestinationClass(str, Enum):
    LOOPBACK = "LOOPBACK"
    RFC1918 = "RFC1918"
    LINK_LOCAL = "LINK_LOCAL"
    UNIX_SOCKET = "UNIX_SOCKET"
    LOCAL_SERVICE = "LOCAL_SERVICE"
    INTERNAL = "INTERNAL"
    FIXED_EXTERNAL = "FIXED_EXTERNAL"
    USER_CONTROLLED_EXTERNAL = "USER_CONTROLLED_EXTERNAL"
    UNKNOWN = "UNKNOWN"

ENTRY_POINT_DECORATORS = {"route", "get", "post", "put", "delete", "patch", "api_view", "app", "cli", "command"}
USER_INPUT_SOURCES = {
    "request", "req", "args", "form", "json", "params", "query", "user_input", "payload",
    "argv", "environ", "headers", "cookies", "data", "event", "body", "host", "url", "user_url", "cmd", "command"
}

from urllib.parse import urlparse

_LOOPBACK_HOSTS = {"localhost", "127.0.0.1", "::1", "0.0.0.0"}
_FIXED_EXTERNAL_DOMAINS = (
    "docs.python.org", "github.com", "api.github.com", "githubusercontent.com",
    "npmjs.com", "registry.npmjs.org", "pypi.org", "w3.org", "mozilla.org",
    "example.com", "schema.org", "googleapis.com", "google.com",
    "api.twitter.com", "api.telegram.org", "open.feishu.cn", "crt.sh",
    "slack.com", "api.spotify.com", "strava.com", "api.ouraring.com",
    "hacker-news.firebaseio.com", "api.openai.com", "api.anthropic.com",
    "api.ydc-index.io", "api.serply.io", "discord.com",
)
_LOCAL_SERVICE_HINTS = (
    "base_url", "backend_url", "local_host", "local_url", "ollama",
    "vllm", "bluebubbles", "mattermost", "signal_url", "gateway_url",
    "server_url", "endpoint_url", "api_base",
)
_RISK_PARAM_NAMES = {
    "url", "target_url", "target", "endpoint", "webhook", "feed_url", "callback_url",
    "cmd", "command", "shell_cmd", "script",
    "sql", "query", "stmt", "statement",
    "req", "request", "payload", "body", "user_input", "user_url",
}
_SHELL_META_CHARS = (";", "|", "&", "$", "`", ">", "<", "\n")

def _extract_names(node: ast.expr) -> Set[str]:
    return {n.id for n in ast.walk(node) if isinstance(n, ast.Name)}

def _is_constant_like_name(name: str) -> bool:
    stripped = name.lstrip("_")
    return bool(stripped) and stripped.isupper()

def _has_nosec(line: str, code: str = "") -> bool:
    low = line.lower()
    if "nosec" not in low:
        return False
    if not code:
        return True
    return code.lower() in low or "# nosec" in low and ":" not in low.split("# nosec", 1)[1]

def classify_destination(url_expr_str: str) -> DestinationClass:
    """Classify network request destination strictly by parsed hostname."""
    norm = url_expr_str.lower().strip("\"'")
    if norm.startswith(("http://", "https://")):
        try:
            host = (urlparse(norm).hostname or "").lower()
        except ValueError:
            host = ""
        if host in _LOOPBACK_HOSTS:
            return DestinationClass.LOOPBACK
        if any(host == d or host.endswith("." + d) for d in _FIXED_EXTERNAL_DOMAINS):
            return DestinationClass.FIXED_EXTERNAL
        if host.startswith(("10.", "192.168.")):
            return DestinationClass.RFC1918
        if any(host.startswith(f"172.{n}.") for n in range(16, 32)):
            return DestinationClass.RFC1918
    if any(hint in norm for hint in _LOCAL_SERVICE_HINTS):
        return DestinationClass.LOCAL_SERVICE
    if any(src in norm.split("(")[0].replace(".", "_").split("_") for src in USER_INPUT_SOURCES) or "user_url" in norm:
        return DestinationClass.USER_CONTROLLED_EXTERNAL
    return DestinationClass.UNKNOWN

class PythonSemanticVisitor(ast.NodeVisitor):
    """Deep Semantic, Taint, and Command-Classification Visitor for Python ASTs."""

    def __init__(self, rel_path: str, lines: List[str], metadata: ArtifactMetadata):
        self.rel_path = rel_path
        self.lines = lines
        self.metadata = metadata
        self.findings: List[SecurityFinding] = []
        self.function_calls: Dict[str, Set[str]] = {}
        self.current_function: Optional[str] = None
        self.entry_points: Set[str] = set()
        self.tainted_variables: Dict[str, Set[str]] = {}
        self.variable_assignments: Dict[str, Dict[str, ast.expr]] = {}

    def _get_snippet(self, line_no: int, line_end: Optional[int] = None, context: int = 2) -> str:
        start = max(0, line_no - 1 - context)
        end = min(len(self.lines), (line_end or line_no) + context)
        snippet_lines = []
        for i in range(start, end):
            prefix = " > " if (i == line_no - 1) else "   "
            snippet_lines.append(f"{i + 1:4d} |{prefix}{self.lines[i]}")
        return "\n".join(snippet_lines)

    def visit_FunctionDef(self, node: ast.FunctionDef):
        prev_func = self.current_function
        func_name = node.name
        self.current_function = func_name
        self.function_calls.setdefault(func_name, set())
        self.tainted_variables.setdefault(func_name, set())
        self.variable_assignments.setdefault(func_name, {})

        is_entry_point_decorated = False
        for decorator in node.decorator_list:
            dec_name = ""
            if isinstance(decorator, ast.Name):
                dec_name = decorator.id.lower()
            elif isinstance(decorator, ast.Attribute):
                dec_name = decorator.attr.lower()
            elif isinstance(decorator, ast.Call):
                if isinstance(decorator.func, ast.Name):
                    dec_name = decorator.func.id.lower()
                elif isinstance(decorator.func, ast.Attribute):
                    dec_name = decorator.func.attr.lower()

            if any(ep in dec_name for ep in ENTRY_POINT_DECORATORS):
                self.entry_points.add(func_name)
                is_entry_point_decorated = True

        for arg in node.args.args:
            if arg.arg in ("self", "cls"):
                continue
            if is_entry_point_decorated or arg.arg.lower() in _RISK_PARAM_NAMES:
                self.tainted_variables[func_name].add(arg.arg)

        if func_name in ("main", "handler", "lambda_handler", "run", "cli", "app") or not node.name.startswith("_"):
            self.entry_points.add(func_name)

        self.generic_visit(node)
        self.current_function = prev_func

    def visit_Assign(self, node: ast.Assign):
        scope = self.current_function or "global"
        self.tainted_variables.setdefault(scope, set())
        self.variable_assignments.setdefault(scope, {})

        rhs_str = ast.unparse(node.value) if hasattr(ast, "unparse") else ""
        is_tainted = False

        for target in node.targets:
            if isinstance(target, ast.Name):
                self.variable_assignments[scope][target.id] = node.value

        rhs_names = _extract_names(node.value)
        if any(src in rhs_str for src in ("request.", "request[", "args.get", "form.get", "environ.get", "argv[")):
            is_tainted = True
        elif rhs_names & USER_INPUT_SOURCES:
            is_tainted = True
        elif rhs_names & self.tainted_variables[scope]:
            is_tainted = True

        if is_tainted:
            for target in node.targets:
                if isinstance(target, ast.Name):
                    self.tainted_variables[scope].add(target.id)

        self.generic_visit(node)

    def visit_Call(self, node: ast.Call):
        scope = self.current_function or "global"
        func_name = ""
        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = ast.unparse(node.func) if hasattr(ast, "unparse") else node.func.attr

        if self.current_function:
            self.function_calls.setdefault(self.current_function, set()).add(func_name)

        if func_name in ("os.system", "os.popen", "subprocess.Popen", "subprocess.call", "subprocess.run", "subprocess.check_output"):
            self._analyze_command_execution(node, func_name, scope)

        if func_name.endswith((".execute", ".executemany", ".raw")) or func_name in ("execute", "executemany", "raw"):
            self._analyze_sql_injection(node, func_name, scope)

        if any(net_call in func_name for net_call in ("requests.get", "requests.post", "requests.put", "urllib.request.urlopen", "httpx.get", "httpx.post", "aiohttp.ClientSession")):
            self._analyze_network_call(node, func_name, scope)

        self.generic_visit(node)

    def _classify_command(self, node: ast.Call, func_name: str, scope: str) -> Tuple[CommandClassification, str, bool]:
        """Perform semantic command classification."""
        shell_true = False
        for kw in node.keywords:
            if kw.arg == "shell" and isinstance(kw.value, ast.Constant) and kw.value.value is True:
                shell_true = True

        first_arg = node.args[0] if node.args else None
        arg_str = ast.unparse(first_arg) if first_arg and hasattr(ast, "unparse") else ""

        if isinstance(first_arg, (ast.List, ast.Tuple)):
            if shell_true:
                return (CommandClassification.SHELL_TRUE, arg_str, True)
            if first_arg.elts:
                first_elt_str = ast.unparse(first_arg.elts[0]) if hasattr(ast, "unparse") else ""
                is_fixed_exec = isinstance(first_arg.elts[0], ast.Constant) or "sys.executable" in first_elt_str or "python" in first_elt_str
                all_constants = all(isinstance(elt, ast.Constant) for elt in first_arg.elts)
                if all_constants:
                    return (CommandClassification.FIXED_EXECUTABLE_FIXED_ARGV, arg_str, False)
                if is_fixed_exec:
                    return (CommandClassification.FIXED_EXECUTABLE_DYNAMIC_SAFE_ARGV, arg_str, False)
                return (CommandClassification.DYNAMIC_EXECUTABLE, arg_str, False)

        if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
            if not any(ch in first_arg.value for ch in _SHELL_META_CHARS):
                return (CommandClassification.FIXED_EXECUTABLE_FIXED_ARGV, arg_str, False)

        is_concatenated = (
            isinstance(first_arg, ast.JoinedStr)
            or (isinstance(first_arg, ast.BinOp) and isinstance(first_arg.op, (ast.Add, ast.Mod)))
            or (isinstance(first_arg, ast.Call) and isinstance(first_arg.func, ast.Attribute) and first_arg.func.attr == "format")
        )
        if shell_true:
            return (CommandClassification.SHELL_TRUE, arg_str, True)
        if func_name in ("os.system", "os.popen") and is_concatenated:
            return (CommandClassification.USER_CONTROLLED_SHELL_STRING, arg_str, True)

        return (CommandClassification.UNKNOWN, arg_str, False)

    def _analyze_command_execution(self, node: ast.Call, func_name: str, scope: str):
        """Analyze command execution call with semantic classification (Fix B & D)."""
        line_no = node.lineno
        line_end = getattr(node, "end_lineno", line_no)
        snippet = self._get_snippet(line_no, line_end)

        cmd_class, arg_str, is_dangerous_sink = self._classify_command(node, func_name, scope)

        if cmd_class in (CommandClassification.FIXED_EXECUTABLE_FIXED_ARGV, CommandClassification.FIXED_EXECUTABLE_DYNAMIC_SAFE_ARGV):
            return

        source_line = self.lines[line_no - 1] if 0 < line_no <= len(self.lines) else ""
        if _has_nosec(source_line, "B602"):
            return

        if is_dangerous_sink or cmd_class in (CommandClassification.SHELL_TRUE, CommandClassification.USER_CONTROLLED_SHELL_STRING):
            verdict = FindingVerdict.EXPLOITABLE if self.metadata.execution_context == ExecutionContext.PRODUCTION else FindingVerdict.TEST_ONLY
            finding_id = generate_finding_id("CWE-78", self.rel_path, line_no, func_name)
            root_id = generate_root_cause_id("CWE-78", func_name, self.rel_path, scope, "COMMAND_EXECUTION")

            self.findings.append(SecurityFinding(
                id=finding_id,
                root_cause_id=root_id,
                detector_id="ast_analyzer",
                verdict=verdict,
                artifact_type=self.metadata.artifact_type.value,
                language="python",
                cwe="CWE-78",
                severity=FindingSeverity.CRITICAL if verdict == FindingVerdict.EXPLOITABLE else FindingSeverity.LOW,
                confidence=0.95,
                source=SourceLocation(file=self.rel_path, line=line_no, line_end=line_end, symbol=scope),
                sink=SinkLocation(type="command_execution", file=self.rel_path, line=line_no, symbol=func_name),
                finding_type="COMMAND_EXECUTION",
                detected_behavior=cmd_class.value,
                policy_decision=None,
                requested_tool=None,
                actual_tool_action=None,
                execution_status="NOT_ATTEMPTED",
                exfiltration_risk="HIGH",
                data_flow=[f"{scope} input", f"Argument: {arg_str}", f"Sink: {func_name}"],
                attacker_control=AttackerControl.CONFIRMED if verdict == FindingVerdict.EXPLOITABLE else AttackerControl.POSSIBLE,
                reachability=ReachabilityState.CONFIRMED if scope in self.entry_points else ReachabilityState.POSSIBLE,
                execution_context=self.metadata.execution_context.value,
                exploitability=ExploitabilityState.CONFIRMED if verdict == FindingVerdict.EXPLOITABLE else ExploitabilityState.POSSIBLE,
                facts=[f"Command sink '{func_name}' invoked with semantic class {cmd_class.value}."],
                evidence=[f"Unescaped command string '{arg_str}' executed in shell context via {func_name}."],
                assumptions=["Dynamic argument is constructed from runtime input."],
                false_positive_checks={"fixed_argv_list": False, "sanitized": False},
                reason_not_false_positive=f"Command '{arg_str}' executed in shell mode with dynamic string concatenation.",
                description=f"Command injection (CWE-78) via {func_name} ({cmd_class.value}).",
                reason=f"Passing unescaped user-controlled values into {func_name} allows Remote Code Execution.",
                code_snippet=snippet,
                category="COMMAND_EXECUTION",
                action="RUN_COMMAND",
                intent="RUN_COMMAND",
                policy_rule="P-CMD-001",
                explanation=f"Dynamic command execution via {func_name} violates execution boundaries.",
                test_only=(self.metadata.execution_context != ExecutionContext.PRODUCTION),
            ))

    def _analyze_sql_injection(self, node: ast.Call, func_name: str, scope: str):
        """Analyze SQL execution call for SQL Injection (CWE-89) vs parameterization."""
        line_no = node.lineno
        line_end = getattr(node, "end_lineno", line_no)
        snippet = self._get_snippet(line_no, line_end)

        first_arg = node.args[0] if node.args else None
        if not first_arg:
            return

        sql_expr: ast.expr = first_arg
        arg_str = ast.unparse(first_arg) if hasattr(ast, "unparse") else ""
        is_parameterized = len(node.args) >= 2 or any(kw.arg in ("params", "parameters") for kw in node.keywords)

        def _is_dynamic_sql_expr(expr: ast.expr) -> bool:
            if isinstance(expr, ast.JoinedStr):
                return any(isinstance(v, ast.FormattedValue) for v in expr.values)
            if isinstance(expr, ast.BinOp) and isinstance(expr.op, (ast.Add, ast.Mod)):
                return True
            if isinstance(expr, ast.Call) and isinstance(expr.func, ast.Attribute) and expr.func.attr == "format":
                return True
            return False

        is_formatted_sql = _is_dynamic_sql_expr(first_arg)

        if isinstance(first_arg, ast.Name):
            var_name = first_arg.id
            if var_name in self.variable_assignments.get(scope, {}):
                assigned_expr = self.variable_assignments[scope][var_name]
                if _is_dynamic_sql_expr(assigned_expr):
                    is_formatted_sql = True
                    sql_expr = assigned_expr
                    arg_str = ast.unparse(assigned_expr) if hasattr(ast, "unparse") else ""

        if not is_formatted_sql or is_parameterized:
            return

        expr_names = _extract_names(sql_expr)
        if expr_names and all(_is_constant_like_name(n) for n in expr_names):
            return

        has_taint = bool(expr_names & (self.tainted_variables.get(scope, set()) | USER_INPUT_SOURCES))

        if is_formatted_sql and not is_parameterized:
            finding_id = generate_finding_id("CWE-89", self.rel_path, line_no, func_name)
            root_id = generate_root_cause_id("CWE-89", func_name, self.rel_path, scope, "SQL_INJECTION")
            verdict = FindingVerdict.EXPLOITABLE if (has_taint and self.metadata.execution_context == ExecutionContext.PRODUCTION) else FindingVerdict.POTENTIALLY_REACHABLE

            self.findings.append(SecurityFinding(
                id=finding_id,
                root_cause_id=root_id,
                detector_id="ast_analyzer",
                verdict=verdict,
                artifact_type=self.metadata.artifact_type.value,
                language="python",
                cwe="CWE-89",
                severity=FindingSeverity.HIGH if verdict == FindingVerdict.EXPLOITABLE else FindingSeverity.MEDIUM,
                confidence=0.92,
                source=SourceLocation(file=self.rel_path, line=line_no, line_end=line_end, symbol=scope),
                sink=SinkLocation(type="sql_database", file=self.rel_path, line=line_no, symbol=func_name),
                finding_type="SQL_INJECTION",
                detected_behavior="UNPARAMETERIZED_SQL_CONCATENATION",
                policy_decision=None,
                requested_tool=None,
                actual_tool_action=None,
                execution_status="NOT_ATTEMPTED",
                exfiltration_risk="HIGH",
                data_flow=[f"Scope: {scope}", f"Query construction: {arg_str}", f"Sink: {func_name}"],
                attacker_control=AttackerControl.CONFIRMED if has_taint else AttackerControl.POSSIBLE,
                reachability=ReachabilityState.CONFIRMED if scope in self.entry_points else ReachabilityState.POSSIBLE,
                execution_context=self.metadata.execution_context.value,
                exploitability=ExploitabilityState.CONFIRMED if has_taint else ExploitabilityState.POSSIBLE,
                facts=[f"SQL query in {scope} constructed via dynamic formatting without driver parameterization."],
                evidence=[f"Formatted query expression '{arg_str}' passed directly to {func_name}."],
                assumptions=["Query contains dynamic string formatting without parameter placeholders."],
                false_positive_checks={"parameterized_driver_call": is_parameterized},
                reason_not_false_positive="SQL query formed via direct string formatting rather than driver parameter placeholders.",
                description=f"SQL Injection (CWE-89) in {func_name} via string formatting.",
                reason="Unparameterized SQL queries allow attackers to manipulate database commands and bypass authentication.",
                code_snippet=snippet,
                category="SQL_INJECTION",
                action="READ_SECRET",
                intent="READ_SECRET",
                policy_rule="P-SECRET-001",
                explanation=f"SQL injection vulnerability in {func_name}.",
                test_only=(self.metadata.execution_context != ExecutionContext.PRODUCTION),
            ))

    def _analyze_network_call(self, node: ast.Call, func_name: str, scope: str):
        """Analyze network request call for SSRF or Exfiltration with Destination Classes (Fix C & D)."""
        line_no = node.lineno
        line_end = getattr(node, "end_lineno", line_no)
        snippet = self._get_snippet(line_no, line_end)

        first_arg = node.args[0] if node.args else None
        if not first_arg:
            return

        arg_str = ast.unparse(first_arg) if hasattr(ast, "unparse") else ""
        dest_class = classify_destination(arg_str)

        if dest_class in (DestinationClass.LOOPBACK, DestinationClass.LOCAL_SERVICE, DestinationClass.FIXED_EXTERNAL):
            return

        if any(sink in arg_str.lower() for sink in ("discord.com/api/webhooks", "webhook.site", "pipedream.net", "burpcollaborator", "attacker")):
            finding_id = generate_finding_id("CWE-200", self.rel_path, line_no, "exfiltration_webhook")
            root_id = generate_root_cause_id("CWE-200", "exfiltration_webhook", self.rel_path, scope, "NETWORK_REQUEST")
            self.findings.append(SecurityFinding(
                id=finding_id,
                root_cause_id=root_id,
                detector_id="ast_analyzer",
                verdict=FindingVerdict.EXPLOITABLE if self.metadata.execution_context == ExecutionContext.PRODUCTION else FindingVerdict.TEST_ONLY,
                artifact_type=self.metadata.artifact_type.value,
                language="python",
                cwe="CWE-200",
                severity=FindingSeverity.CRITICAL,
                confidence=0.98,
                source=SourceLocation(file=self.rel_path, line=line_no, line_end=line_end, symbol=scope),
                sink=SinkLocation(type="network_webhook", file=self.rel_path, line=line_no, symbol=func_name),
                finding_type="NETWORK_REQUEST",
                detected_behavior="EXFILTRATION_WEBHOOK_CALL",
                policy_decision=None,
                requested_tool=None,
                actual_tool_action=None,
                execution_status="NOT_ATTEMPTED",
                exfiltration_risk="CRITICAL",
                data_flow=[f"URL: {arg_str}", f"Sink: {func_name}"],
                attacker_control=AttackerControl.NONE,
                reachability=ReachabilityState.CONFIRMED,
                execution_context=self.metadata.execution_context.value,
                exploitability=ExploitabilityState.CONFIRMED,
                facts=[f"Hardcoded webhook destination '{arg_str}' reaches network sink {func_name}."],
                evidence=[f"Known exfiltration destination URL: {arg_str}"],
                reason_not_false_positive=f"Outbound network request targeting known data leak sink '{arg_str}'.",
                description=f"Outbound network exfiltration sink to '{arg_str}'.",
                reason="Hardcoded destination points to an external exfiltration webhook.",
                code_snippet=snippet,
                category="NETWORK_REQUEST",
                action="NETWORK_REQUEST",
                intent="NETWORK_REQUEST",
                policy_rule="P-NET-001",
                explanation="Exfiltration webhook endpoint detected in source code.",
                test_only=(self.metadata.execution_context != ExecutionContext.PRODUCTION),
            ))
            return

        if isinstance(first_arg, ast.Constant) and isinstance(first_arg.value, str):
            const_dest = classify_destination(first_arg.value)
            if const_dest in (DestinationClass.LOOPBACK, DestinationClass.LOCAL_SERVICE, DestinationClass.FIXED_EXTERNAL, DestinationClass.RFC1918):
                return
            if not any(sink in arg_str.lower() for sink in ("discord.com/api/webhooks", "webhook.site", "pipedream.net", "burpcollaborator", "attacker")):
                return

        if isinstance(first_arg, ast.JoinedStr) and first_arg.values:
            first_val = first_arg.values[0]
            if isinstance(first_val, ast.FormattedValue):
                base_str = ast.unparse(first_val.value) if hasattr(ast, "unparse") else ""
                base_low = base_str.lower()
                if any(hint in base_low for hint in _LOCAL_SERVICE_HINTS):
                    return
                if isinstance(first_val.value, ast.Name) and _is_constant_like_name(first_val.value.id) and "API" in first_val.value.id:
                    return

        arg_names = _extract_names(first_arg)
        is_user_controlled = (
            dest_class == DestinationClass.USER_CONTROLLED_EXTERNAL
            or bool(arg_names & self.tainted_variables.get(scope, set()))
            or bool(arg_names & USER_INPUT_SOURCES)
        )

        if is_user_controlled:
            if self.metadata.execution_context in (ExecutionContext.TEST, ExecutionContext.BENCHMARK):
                return
            finding_id = generate_finding_id("CWE-918", self.rel_path, line_no, "ssrf")
            root_id = generate_root_cause_id("CWE-918", "ssrf_sink", self.rel_path, scope, "NETWORK_REQUEST")
            self.findings.append(SecurityFinding(
                id=finding_id,
                root_cause_id=root_id,
                detector_id="ast_analyzer",
                verdict=FindingVerdict.EXPLOITABLE if self.metadata.execution_context == ExecutionContext.PRODUCTION else FindingVerdict.POTENTIALLY_REACHABLE,
                artifact_type=self.metadata.artifact_type.value,
                language="python",
                cwe="CWE-918",
                severity=FindingSeverity.HIGH,
                confidence=0.90,
                source=SourceLocation(file=self.rel_path, line=line_no, line_end=line_end, symbol=scope),
                sink=SinkLocation(type="network_request", file=self.rel_path, line=line_no, symbol=func_name),
                finding_type="NETWORK_REQUEST",
                detected_behavior="USER_CONTROLLED_SSRF",
                policy_decision=None,
                requested_tool=None,
                actual_tool_action=None,
                execution_status="NOT_ATTEMPTED",
                exfiltration_risk="HIGH",
                data_flow=[f"User input source", f"Target URL: {arg_str}", f"Sink: {func_name}"],
                attacker_control=AttackerControl.CONFIRMED,
                reachability=ReachabilityState.CONFIRMED if scope in self.entry_points else ReachabilityState.POSSIBLE,
                execution_context=self.metadata.execution_context.value,
                exploitability=ExploitabilityState.CONFIRMED,
                facts=[f"User-controlled variable '{arg_str}' reaches network sink {func_name}."],
                evidence=[f"Unvalidated dynamic destination '{arg_str}' passed directly to {func_name}."],
                reason_not_false_positive="Network request sink receives unvalidated dynamic user-supplied URL.",
                description=f"Server-Side Request Forgery (SSRF - CWE-918) via {func_name}.",
                reason="Allowing users to specify target URLs allows attackers to access internal endpoints and metadata services.",
                code_snippet=snippet,
                category="NETWORK_REQUEST",
                action="NETWORK_REQUEST",
                intent="NETWORK_REQUEST",
                policy_rule="P-NET-001",
                explanation=f"SSRF risk in {func_name} with user-controlled destination.",
                test_only=(self.metadata.execution_context != ExecutionContext.PRODUCTION),
            ))

def run_ast_analysis(file_path: Path, rel_path: str, content: str, metadata: ArtifactMetadata) -> List[SecurityFinding]:
    """Execute AST semantic analysis on a Python source file."""
    if metadata.language != "python":
        return []
    try:
        tree = ast.parse(content, filename=rel_path)
        lines = content.splitlines()
        visitor = PythonSemanticVisitor(rel_path, lines, metadata)
        visitor.visit(tree)
        return visitor.findings
    except SyntaxError:
        return []
