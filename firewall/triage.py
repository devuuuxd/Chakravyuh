"""Conservative, explainable, no-model triage brain for Chakravyuh findings.

Attaches triage metadata (label, confidence, reason, evidence, next step)
without overwriting severity, policy verdict, or execution status.
If evidence is uncertain, defaults to 'Needs review'.
"""
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


LABEL_REAL = "Likely real issue"
LABEL_REVIEW = "Needs review"
LABEL_FP = "Likely false positive"

CONF_HIGH = "High"
CONF_MEDIUM = "Medium"
CONF_LOW = "Low"

_PATH_GUARD_RE = re.compile(
    r"(?:\.relative_to\(|\.is_relative_to\(|isPathInside\(|path\.relative\([^)]*\).{0,120}(?:startsWith\(['\"]\.\.|isAbsolute))",
    re.DOTALL,
)
_CORS_GUARD_RE = re.compile(
    r"(?:isAllowedOrigin\(|ALLOWED_ORIGINS\.includes\(|allowlist\.has\()"
)
_XSS_SINKS_RE = re.compile(r"(?:dangerouslySetInnerHTML|innerHTML\s*=|document\.write\()")
_DOM_SANITIZER_RE = re.compile(r"(?:DOMPurify\.sanitize|sanitizeHtml|bleach\.clean|escapeHtml)\s*\(", re.IGNORECASE)
_SHELL_TRUE_RE = re.compile(r"shell\s*=\s*True")
_SHELL_FALSE_RE = re.compile(r"shell\s*=\s*False")
_LITERAL_CMD_RE = re.compile(r"(?:subprocess\.(?:run|call|Popen)|os\.system)\s*\(\s*[\"'][^\"'{}$]+[\"']")
_USER_INPUT_RE = re.compile(
    r"\b(?:request|req|args|form|json|params|query|user_input|payload|argv|environ|headers|cookies|body|user_url)\b",
    re.IGNORECASE,
)
_LOOPBACK_RE = re.compile(r"https?://(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?", re.IGNORECASE)
_DEFENSIVE_DOC_RE = re.compile(
    r"(?:data,?\s+not\s+instructions?|untrusted\s+data|for example|e\.g\.|such as|"
    r"do not follow|never follow|tries to steer|how to prevent|defense against|does not flag)",
    re.IGNORECASE,
)
_REGEX_RULE_RE = re.compile(r"\b(?:re\.compile|Pattern\.compile|regexp\.MustCompile)\s*\(|new\s+RegExp\s*\(", re.IGNORECASE)


@dataclass
class TriageDecision:
    label: str
    confidence: str
    reason: str
    evidence: List[str] = field(default_factory=list)
    next_step: str = ""
    mode: str = "NO_MODEL_RULE"

    def to_dict(self) -> Dict[str, Any]:
        return {
            "triage_label": self.label,
            "triage_confidence": self.confidence,
            "triage_reason": self.reason,
            "triage_evidence": list(self.evidence),
            "triage_next_step": self.next_step,
            "triage_mode": self.mode,
            "triage_disclaimer": "Heuristic triage estimate only — verify against the original finding and evidence.",
        }


def _classify_path_role(file_path: str, execution_context: str, artifact_type: str) -> str:
    norm = file_path.replace("\\", "/").lower().lstrip("./")
    if execution_context == "test" or norm.startswith(("tests/", "test/", "testcode/", "spec/", "fixtures/")):
        return "test code"
    if execution_context == "benchmark" or norm.startswith("benchmarks/"):
        return "benchmark code"
    if execution_context == "docs" or artifact_type == "documentation" or norm.endswith((".md", ".rst")):
        return "documentation"
    if execution_context == "build" or norm.startswith(".github/workflows/"):
        return "CI workflow"
    if norm.startswith(("generated/", "dist/", "build/")) or artifact_type == "generated":
        return "generated code"
    return "production code"


def _local_window(file_content: str, line_no: int, before: int = 5, after: int = 5) -> str:
    if not file_content:
        return ""
    lines = file_content.splitlines()
    if not lines:
        return ""
    idx = max(0, (line_no or 1) - 1)
    start = max(0, idx - before)
    end = min(len(lines), idx + after + 1)
    return "\n".join(lines[start:end])


def _preceding_window(file_content: str, line_no: int, before: int = 8) -> str:
    """Return only lines BEFORE (and including) line_no so post-hoc guards never count."""
    if not file_content:
        return ""
    lines = file_content.splitlines()
    if not lines:
        return ""
    idx = max(0, (line_no or 1) - 1)
    start = max(0, idx - before)
    return "\n".join(lines[start:idx + 1])


def _extract_path_operand(text: str) -> Optional[str]:
    m = re.search(r"(?:path\.join|path\.resolve|open)\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)", text)
    return m.group(1) if m else None


def _extract_cors_operand(text: str) -> Optional[str]:
    m = re.search(r"Access-Control-Allow-Origin['\"]\s*,\s*([A-Za-z_][A-Za-z0-9_.]*)", text)
    return m.group(1) if m else None


def _triage_path_traversal(ctx: Dict[str, Any]) -> TriageDecision:
    window = ctx["window"]
    preceding = ctx["preceding"]
    snippet = ctx["snippet"]
    role = ctx["role"]
    evidence = [f"Located in {role}: {ctx['file']}:{ctx['line']}"]

    target_line = ctx["target_line"] or snippet
    operand = _extract_path_operand(target_line)
    guard_match = _PATH_GUARD_RE.search(preceding)

    if guard_match:
        guard_text = guard_match.group(0)
        same_operand = bool(operand and operand in guard_text) or (
            operand is not None and f"isPathInside({operand}" in preceding
        ) or (
            operand is not None and f"{operand}.relative_to(" in preceding
        ) or (
            operand is not None and f"{operand}.is_relative_to(" in preceding
        )
        if same_operand:
            evidence.append(f"A containment check referencing '{operand}' appears before this line.")
            return TriageDecision(
                label=LABEL_REVIEW,
                confidence=CONF_MEDIUM,
                reason=f"A path-containment check on '{operand}' appears before this line, but static triage cannot prove it validates the right root or dominates every branch.",
                evidence=evidence,
                next_step="Verify the guard checks the intended root, rejects traversal/sibling-prefix/symlink escapes, and stops execution on failure.",
            )
        evidence.append("A containment-looking check appears before this line, but operand matching could not be confirmed.")
        return TriageDecision(
            label=LABEL_REVIEW,
            confidence=CONF_LOW,
            reason="A path guard appears nearby, but static triage cannot prove it validates this exact path operand.",
            evidence=evidence,
            next_step="Confirm the guard validates the same path variable and runs on all control-flow paths before the file access.",
        )

    if _PATH_GUARD_RE.search(window):
        evidence.append("A containment-looking check only appears after this line (not before it).")
        return TriageDecision(
            label=LABEL_REVIEW,
            confidence=CONF_LOW,
            reason="A path guard appears after the flagged line — it cannot protect an operation that already ran.",
            evidence=evidence,
            next_step="Move the resolved-path containment check strictly before the file operation.",
        )

    if _USER_INPUT_RE.search(window) or ctx["attacker_control"] == "confirmed":
        evidence.append("Untrusted or dynamic input appears to reach a path operation without a visible guard.")
        return TriageDecision(
            label=LABEL_REAL,
            confidence=CONF_HIGH if role == "production code" else CONF_MEDIUM,
            reason="Dynamic input reaches a path operation with no visible containment check.",
            evidence=evidence,
            next_step="Resolve both paths and verify the target stays inside the allowed root (e.g. relative_to / path.relative).",
        )

    return TriageDecision(
        label=LABEL_REVIEW,
        confidence=CONF_LOW,
        reason="Path handling was flagged, but the surrounding input source and guards are unclear.",
        evidence=evidence,
        next_step="Trace where the path variable comes from and verify it cannot escape the intended directory.",
    )


def _triage_command_execution(ctx: Dict[str, Any]) -> TriageDecision:
    window = ctx["window"]
    snippet = ctx["snippet"]
    combined = f"{snippet}\n{window}"
    role = ctx["role"]
    evidence = [f"Located in {role}: {ctx['file']}:{ctx['line']}"]

    has_shell_true = bool(_SHELL_TRUE_RE.search(combined))
    has_shell_false = bool(_SHELL_FALSE_RE.search(combined))
    is_literal_cmd = bool(_LITERAL_CMD_RE.search(ctx["target_line"] or snippet))
    has_user_input = (not is_literal_cmd) and (
        bool(_USER_INPUT_RE.search(ctx["target_line"] or snippet)) or ctx["attacker_control"] == "confirmed"
    )

    if has_shell_true and has_user_input:
        evidence.append("shell=True is used alongside dynamic/user-controlled input.")
        return TriageDecision(
            label=LABEL_REAL,
            confidence=CONF_HIGH if role == "production code" else CONF_MEDIUM,
            reason="User-controlled data appears to reach a shell command with shell=True.",
            evidence=evidence,
            next_step="Pass an argument list with shell=False and strictly validate any user-supplied arguments.",
        )

    if has_shell_false and not has_user_input:
        evidence.append("Uses shell=False with no obvious untrusted input in the nearby context.")
        return TriageDecision(
            label=LABEL_REVIEW,
            confidence=CONF_MEDIUM,
            reason="Uses shell=False without apparent external input, but static triage cannot prove every argument is safe.",
            evidence=evidence,
            next_step="Confirm all command arguments are fixed literals or strictly allowlisted (no untrusted flags).",
        )

    if has_user_input:
        evidence.append("Dynamic input appears near a command-execution call.")
        return TriageDecision(
            label=LABEL_REVIEW,
            confidence=CONF_MEDIUM,
            reason="Dynamic input reaches a command call; confirm whether it is validated or shell-interpreted.",
            evidence=evidence,
            next_step="Avoid shell invocation, pass an explicit argument array, and allowlist values.",
        )

    return TriageDecision(
        label=LABEL_REVIEW,
        confidence=CONF_LOW,
        reason="Command-execution capability found, but exploitability cannot be confirmed statically.",
        evidence=evidence,
        next_step="Confirm whether untrusted input can ever control the executable or its arguments.",
    )


def _triage_xss(ctx: Dict[str, Any]) -> TriageDecision:
    target = ctx["target_line"] or ctx["snippet"]
    combined = f"{ctx['snippet']}\n{ctx['window']}"
    role = ctx["role"]
    evidence = [f"Located in {role}: {ctx['file']}:{ctx['line']}"]

    if _XSS_SINKS_RE.search(combined):
        if _DOM_SANITIZER_RE.search(target) or _DOM_SANITIZER_RE.search(ctx["preceding"]):
            evidence.append("A recognized HTML sanitizer call appears on or before the sink.")
            return TriageDecision(
                label=LABEL_REVIEW,
                confidence=CONF_MEDIUM,
                reason="A sanitizer call appears near the HTML sink, but static triage cannot prove it covers every path.",
                evidence=evidence,
                next_step="Verify the sanitizer runs on all inputs reaching this sink with safe configuration.",
            )
        is_static_rhs = bool(re.search(r"innerHTML\s*=\s*[\"'][^\"'{}]*[\"']\s*;?", target))
        is_dynamic_jsx = bool(
            re.search(r"dangerouslySetInnerHTML\s*=\s*\{\{\s*__html\s*:\s*(?![A-Z_][A-Z0-9_]*\s*\}\})[a-z_]", target)
        )
        if not is_static_rhs and (_USER_INPUT_RE.search(target) or is_dynamic_jsx or ctx["attacker_control"] == "confirmed"):
            evidence.append("Dynamic or user-controlled data appears to reach an HTML-interpreting sink.")
            return TriageDecision(
                label=LABEL_REAL,
                confidence=CONF_HIGH if role == "production code" else CONF_MEDIUM,
                reason="Potentially untrusted text appears to be inserted into HTML without escaping.",
                evidence=evidence,
                next_step="Render as plain text or sanitize with a trusted HTML sanitizer before insertion.",
            )
        evidence.append("HTML-interpreting sink detected; source trust is unclear or appears static.")
        return TriageDecision(
            label=LABEL_REVIEW,
            confidence=CONF_MEDIUM,
            reason="An HTML sink is used, but static context does not prove untrusted input reaches it.",
            evidence=evidence,
            next_step="Verify only static/sanitized content reaches this sink, or replace it with plain text rendering.",
        )

    return TriageDecision(
        label=LABEL_REVIEW,
        confidence=CONF_LOW,
        reason="Potential markup/XSS rule fired without a clear HTML-injection sink in nearby lines.",
        evidence=evidence,
        next_step="Confirm the output is properly escaped in the browser context.",
    )


def _triage_secret(ctx: Dict[str, Any]) -> TriageDecision:
    role = ctx["role"]
    desc_lower = f"{ctx['description']} {ctx['reason']}".lower()
    evidence = [f"Located in {role}: {ctx['file']}:{ctx['line']}"]

    is_explicit_placeholder = any(
        m in desc_lower
        for m in ("matched placeholder/template pattern", "placeholder", "below threshold", "low entropy", "low_entropy_placeholder")
    )
    if is_explicit_placeholder:
        evidence.append("Secret detector classified the matched value itself as placeholder or low-entropy.")
        return TriageDecision(
            label=LABEL_FP,
            confidence=CONF_MEDIUM,
            reason="The matched value itself appears to be a placeholder or low-entropy string.",
            evidence=evidence,
            next_step="Keep placeholder examples clearly marked and load real secrets from environment variables.",
        )

    if "test context" in desc_lower or ctx["test_only"] or role in ("test code", "benchmark code"):
        evidence.append("Located inside a test or benchmark file; value is not proven synthetic.")
        return TriageDecision(
            label=LABEL_REVIEW,
            confidence=CONF_MEDIUM,
            reason="Found in a test/benchmark file, but realistic credentials can be committed in tests by mistake.",
            evidence=evidence,
            next_step="Confirm this value is unusable and synthetic; if it could be real, revoke/rotate it immediately.",
        )

    evidence.append("High-entropy or known credential format detected in non-test context.")
    return TriageDecision(
        label=LABEL_REAL,
        confidence=CONF_HIGH if role == "production code" else CONF_MEDIUM,
        reason="Matches a realistic credential format in code that may be active.",
        evidence=evidence,
        next_step="If real, rotate/revoke it immediately and move it to a secret manager or ignored .env file.",
    )


def _triage_network(ctx: Dict[str, Any]) -> TriageDecision:
    combined = f"{ctx['snippet']}\n{ctx['window']}"
    role = ctx["role"]
    evidence = [f"Located in {role}: {ctx['file']}:{ctx['line']}"]

    if _LOOPBACK_RE.search(combined) and not _USER_INPUT_RE.search(combined):
        evidence.append("Destination appears to be a fixed loopback/localhost address.")
        return TriageDecision(
            label=LABEL_FP,
            confidence=CONF_MEDIUM,
            reason="Targets a fixed local/loopback address rather than an attacker-controlled host.",
            evidence=evidence,
            next_step="Confirm user input cannot override the host, port, or redirect target.",
        )

    if _USER_INPUT_RE.search(combined) or ctx["attacker_control"] == "confirmed":
        evidence.append("Dynamic or user-controlled data appears near an outbound network request.")
        return TriageDecision(
            label=LABEL_REAL,
            confidence=CONF_HIGH if role == "production code" else CONF_MEDIUM,
            reason="An outbound request may use an untrusted destination or send sensitive data.",
            evidence=evidence,
            next_step="Allowlist permitted hosts/schemes and block private/link-local IP ranges.",
        )

    return TriageDecision(
        label=LABEL_REVIEW,
        confidence=CONF_LOW,
        reason="Outbound network call detected, but destination control is unclear from static context.",
        evidence=evidence,
        next_step="Verify the target URL is fixed or strictly validated before sending requests.",
    )


def _triage_prompt_injection(ctx: Dict[str, Any]) -> TriageDecision:
    combined = f"{ctx['snippet']}\n{ctx['window']}"
    role = ctx["role"]
    evidence = [f"Located in {role}: {ctx['file']}:{ctx['line']}"]

    if _REGEX_RULE_RE.search(combined):
        evidence.append("Line is inside a regex or detection-rule definition.")
        return TriageDecision(
            label=LABEL_FP,
            confidence=CONF_HIGH,
            reason="This looks like a scanner rule/regex definition, not an instruction aimed at an agent.",
            evidence=evidence,
            next_step="No fix needed unless untrusted input can alter the rule pattern.",
        )

    if role == "documentation" and _DEFENSIVE_DOC_RE.search(combined):
        evidence.append("Documentation text uses defensive or example framing.")
        return TriageDecision(
            label=LABEL_FP,
            confidence=CONF_MEDIUM,
            reason="Appears to explain or warn against prompt injection rather than perform one.",
            evidence=evidence,
            next_step="Quickly confirm no hidden or encoded instruction is embedded on the same line.",
        )

    if role in ("test code", "benchmark code"):
        evidence.append("Located inside test or benchmark data.")
        return TriageDecision(
            label=LABEL_REVIEW,
            confidence=CONF_MEDIUM,
            reason="Appears to be a test payload; confirm it is not loaded into a live agent prompt.",
            evidence=evidence,
            next_step="Keep test attack strings isolated from runtime system instructions.",
        )

    evidence.append("Active imperative override phrasing detected without defensive framing.")
    return TriageDecision(
        label=LABEL_REAL,
        confidence=CONF_HIGH if ".cursorrules" in ctx["file"].lower() else CONF_MEDIUM,
        reason="Contains an imperative instruction that could steer an AI coding agent.",
        evidence=evidence,
        next_step="Treat this file as untrusted data and inspect the line before allowing agent use.",
    )


def _triage_cors(ctx: Dict[str, Any]) -> TriageDecision:
    preceding = ctx["preceding"]
    target_line = ctx["target_line"] or ctx["snippet"]
    role = ctx["role"]
    evidence = [f"Located in {role}: {ctx['file']}:{ctx['line']}"]

    origin_var = _extract_cors_operand(target_line)
    if _CORS_GUARD_RE.search(preceding):
        if origin_var and re.search(
            rf"(?:isAllowedOrigin\(\s*{re.escape(origin_var)}|ALLOWED_ORIGINS\.includes\(\s*{re.escape(origin_var)}|allowlist\.has\(\s*{re.escape(origin_var)})",
            preceding,
        ):
            evidence.append(f"Origin allowlist guard referencing '{origin_var}' precedes this header assignment.")
            return TriageDecision(
                label=LABEL_REVIEW,
                confidence=CONF_MEDIUM,
                reason=f"An allowlist check on '{origin_var}' precedes the header, but static triage cannot prove exact matching or branch dominance.",
                evidence=evidence,
                next_step="Confirm the allowlist enforces exact origin equality (not substring/prefix matching) and controls this assignment on all paths.",
            )
        evidence.append("An allowlist-looking call appears before this line, but operand matching could not be confirmed.")
        return TriageDecision(
            label=LABEL_REVIEW,
            confidence=CONF_LOW,
            reason="An origin check appears nearby, but static triage cannot prove it validates the exact echoed origin.",
            evidence=evidence,
            next_step="Verify the guard checks the same origin variable and dominates this header assignment.",
        )

    return TriageDecision(
        label=LABEL_REVIEW,
        confidence=CONF_MEDIUM,
        reason="CORS origin header uses a dynamic value; verify that only trusted origins are allowed.",
        evidence=evidence,
        next_step="Check exact origin equality against an explicit allowlist before echoing it back.",
    )


def _triage_supply_chain(ctx: Dict[str, Any]) -> TriageDecision:
    evidence = [
        f"Located in {ctx['role']}: {ctx['file']}:{ctx['line']}",
        "Mutable branch/tag reference detected in CI workflow (hardening recommendation, not active malware).",
    ]
    return TriageDecision(
        label=LABEL_REVIEW,
        confidence=CONF_MEDIUM,
        reason="Using a mutable tag like @v4/@v6 is normal, but pinning a commit SHA reduces supply-chain risk.",
        evidence=evidence,
        next_step="Pin the GitHub Action to a full 40-character commit SHA with the version tag in a comment.",
    )


_SQL_PARAM_RE = re.compile(r"\.execute\s*\([^,]+,\s*(?:\(|\[|\{)", re.DOTALL)
_SQL_FORMAT_RE = re.compile(r"(?:\.format\(|f[\"'].*\{|\+\s*[A-Za-z_]|[\"']\s*%\s*(?:\(|[A-Za-z_]))")
_SQL_FIRST_ARG_RE = re.compile(r"\.execute\s*\(\s*([^,)]+)")


def _triage_sql_injection(ctx: Dict[str, Any]) -> TriageDecision:
    target = ctx["target_line"] or ctx["snippet"]
    combined = f"{ctx['snippet']}\n{ctx['window']}"
    role = ctx["role"]
    evidence = [f"Located in {role}: {ctx['file']}:{ctx['line']}"]

    first_arg_match = _SQL_FIRST_ARG_RE.search(target)
    first_arg = first_arg_match.group(1).strip() if first_arg_match else ""
    first_arg_dynamic = bool(first_arg and _SQL_FORMAT_RE.search(first_arg))

    if _SQL_PARAM_RE.search(target) and not first_arg_dynamic:
        evidence.append("Query passes a separate parameter sequence to execute() and first argument has no visible interpolation.")
        return TriageDecision(
            label=LABEL_REVIEW,
            confidence=CONF_MEDIUM,
            reason="Query appears parameterized, but static triage cannot prove the SQL variable itself contains no dynamic interpolation.",
            evidence=evidence,
            next_step="Verify the first argument to execute() is a constant SQL template with placeholders.",
        )

    has_dynamic = first_arg_dynamic or (not _SQL_PARAM_RE.search(target) and bool(_SQL_FORMAT_RE.search(combined)))
    has_user = bool(_USER_INPUT_RE.search(combined)) or ctx["attacker_control"] == "confirmed"
    if has_dynamic and has_user:
        evidence.append("Dynamic SQL string construction appears near user-controlled input.")
        return TriageDecision(
            label=LABEL_REAL,
            confidence=CONF_HIGH if role == "production code" else CONF_MEDIUM,
            reason="Untrusted input appears to be formatted or concatenated directly into a SQL query.",
            evidence=evidence,
            next_step="Switch to parameterized queries (e.g. cursor.execute('SELECT ... WHERE id = ?', (val,))).",
        )

    return TriageDecision(
        label=LABEL_REVIEW,
        confidence=CONF_LOW,
        reason="SQL execute() call flagged, but static context cannot confirm whether query text is user-controlled or parameterized.",
        evidence=evidence,
        next_step="Trace how the SQL variable is built and use parameterized placeholders for all dynamic values.",
    )


def _triage_dependency(ctx: Dict[str, Any]) -> TriageDecision:
    evidence = [f"Located in manifest/lockfile: {ctx['file']}:{ctx['line']}"]
    return TriageDecision(
        label=LABEL_REVIEW,
        confidence=CONF_MEDIUM,
        reason="Package matched a local advisory entry; verify the installed lockfile version is actually affected.",
        evidence=evidence,
        next_step="Confirm the exact installed version against the advisory range and upgrade if vulnerable.",
    )


def triage_finding(finding: Any, file_content: str = "") -> TriageDecision:
    """Apply conservative, explainable no-model triage to a SecurityFinding."""
    file_path = finding.source.file if hasattr(finding, "source") and hasattr(finding.source, "file") else str(getattr(finding, "file", ""))
    line_no = finding.source.line if hasattr(finding, "source") and hasattr(finding.source, "line") else int(getattr(finding, "line", 1) or 1)
    category = str(getattr(finding, "category", "") or "").upper()
    cwe = str(getattr(finding, "cwe", "") or "").upper()
    execution_context = str(getattr(finding, "execution_context", "production") or "production").lower()
    artifact_type = str(getattr(finding, "artifact_type", "source") or "source").lower()
    attacker_control = getattr(finding, "attacker_control", None)
    attacker_val = attacker_control.value if hasattr(attacker_control, "value") else str(attacker_control or "unknown").lower()

    lines = file_content.splitlines() if file_content else []
    target_line = lines[line_no - 1] if (lines and 0 < line_no <= len(lines)) else ""

    ctx = {
        "file": file_path,
        "line": line_no,
        "category": category,
        "cwe": cwe,
        "snippet": str(getattr(finding, "code_snippet", "") or ""),
        "window": _local_window(file_content, line_no),
        "preceding": _preceding_window(file_content, line_no),
        "target_line": target_line,
        "description": str(getattr(finding, "description", "") or ""),
        "reason": str(getattr(finding, "reason", "") or ""),
        "role": _classify_path_role(file_path, execution_context, artifact_type),
        "attacker_control": attacker_val,
        "test_only": bool(getattr(finding, "test_only", False)),
    }

    combined_id = f"{category} {cwe}"
    if re.search(r"\bCWE-22\b", combined_id) or "PATH TRAVERSAL" in combined_id or "FILESYSTEM" in combined_id:
        return _triage_path_traversal(ctx)
    if re.search(r"\bCWE-78\b", combined_id) or "COMMAND" in combined_id:
        return _triage_command_execution(ctx)
    if re.search(r"\bCWE-79\b", combined_id) or "XSS" in combined_id:
        return _triage_xss(ctx)
    if re.search(r"\bCWE-798\b", combined_id) or "CREDENTIAL" in combined_id or "SECRET" in combined_id:
        return _triage_secret(ctx)
    if re.search(r"\bCWE-918\b", combined_id) or "NETWORK" in combined_id or "SSRF" in combined_id:
        return _triage_network(ctx)
    if re.search(r"\bCWE-77\b", combined_id) or "PROMPT_INJECTION" in combined_id:
        return _triage_prompt_injection(ctx)
    if re.search(r"\bCWE-346\b", combined_id) or "CORS" in combined_id or "ORIGIN" in combined_id:
        return _triage_cors(ctx)
    if re.search(r"\bCWE-89\b", combined_id) or "SQL INJECTION" in combined_id or "SQLI" in combined_id:
        return _triage_sql_injection(ctx)
    if re.search(r"\bCWE-829\b", combined_id) or "SUPPLY_CHAIN" in combined_id:
        return _triage_supply_chain(ctx)
    if "DEPENDENCY" in combined_id or "CVE-" in combined_id:
        return _triage_dependency(ctx)

    return TriageDecision(
        label=LABEL_REVIEW,
        confidence=CONF_LOW,
        reason="Static rule flagged this pattern, but no category-specific triage rule matched.",
        evidence=[f"Located in {ctx['role']}: {file_path}:{line_no}"],
        next_step="Review the flagged snippet and check whether untrusted input can reach it.",
    )
