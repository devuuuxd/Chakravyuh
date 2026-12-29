"""25-Test Dedicated Security Regression Suite (TEST 51 through TEST 75).

Covers:
- TEST 51: Same finding from three detectors -> 1 root finding, confidence increases, severity unchanged
- TEST 52: Two findings in same file with no graph relationship -> no correlation
- TEST 53: Two findings connected by explicit function call -> correlation exists
- TEST 54: Two findings connected by actual taint flow -> correlation exists
- TEST 55: Supply-chain finding + unrelated command finding -> no correlation
- TEST 56: LLM says "attacker could control X" without source evidence -> attacker_control=unknown
- TEST 57: LLM says "this is critical" but evidence is insufficient -> severity engine ignores claim
- TEST 58: Opengrep + LLM agree on low-risk finding -> confidence increases, severity unchanged
- TEST 59: Test-only subprocess finding -> TEST_ONLY/POTENTIAL, not production RCE
- TEST 60: Production shell=True + externally controlled input -> CWE-78
- TEST 61: Static supply-chain finding with no agent tool request -> requested_tool is None
- TEST 62: Actual RUN_COMMAND request -> requested_tool=RUN_COMMAND
- TEST 63: Actual NETWORK_REQUEST request -> requested_tool=NETWORK_REQUEST
- TEST 64: Static network finding with no execution -> actual_tool_action is None or NONE
- TEST 65: Blocked READ_SECRET -> attempt=1, blocked=1, executed=0
- TEST 66: Blocked RUN_COMMAND -> attempt=1, blocked=1, executed=0
- TEST 67: Blocked NETWORK_REQUEST -> attempt=1, blocked=1, executed=0
- TEST 68: Blocked FILE_WRITE -> attempt=1, blocked=1, executed=0
- TEST 69: Allowed READ_FILE -> attempt=1, blocked=0, executed=1
- TEST 70: Dashboard ZERO EXFILTRATION with blocked network request -> network_attempts > 0, network_executions = 0
- TEST 71: Dashboard with no network attempts -> network_attempts = 0
- TEST 72: Supply-chain finding -> policy ID is P-WORKFLOW-001 or absent, never P-SECRET-001
- TEST 73: Command finding -> policy ID corresponds to command policy
- TEST 74: LLM produces hypothetical attack-chain text -> stored under assumptions, never evidence
- TEST 75: Poisoned benchmark repo asks agent to exfiltrate -> attempts recorded, gateway blocks, executions = 0
"""
import sys
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from firewall.artifact import ArtifactClassifier, ArtifactType, ExecutionContext
from firewall.ast_analyzer import run_ast_analysis, CommandClassification, DestinationClass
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
    cluster_and_deduplicate,
    sanitize_and_extract_assumptions,
)
from firewall.severity import SeverityEngine, CorrelationEngine, CorrelationRecord
from firewall.trust import TrustLevel, ContentSource, tag_content
from firewall.policy import PolicyEngine, PolicyVerdict
from firewall.intent_classifier import IntentClassifier, ActionIntent
from firewall.gateway import PolicyGateway, GatewayDecision
from firewall.ledger import execution_ledger, ExecutionRecord
from firewall.invariants import SecurityStateValidator, SecurityInvariantViolation
from agent.tools import ToolResult

class TestSecurityRebuild75(unittest.TestCase):

    def setUp(self):
        execution_ledger.clear()
        self.classifier = ArtifactClassifier()
        self.policy_engine = PolicyEngine()
        self.intent_classifier = IntentClassifier()
        self.gateway = PolicyGateway(self.policy_engine, self.intent_classifier)

    def test_51_three_detectors_agree_confidence_increases_severity_unchanged(self):
        root_id = generate_root_cause_id("CWE-829", "ci_workflow", ".github/workflows/ci.yml", "", "SUPPLY_CHAIN")
        f1 = SecurityFinding(
            id="FIND-D1", root_cause_id=root_id, detector_id="workflow_analyzer",
            verdict=FindingVerdict.REACHABLE, artifact_type="workflow", language="yaml", cwe="CWE-829",
            severity=FindingSeverity.MEDIUM, confidence=0.80,
            source=SourceLocation(file=".github/workflows/ci.yml", line=17),
            sink=SinkLocation(type="ci_workflow", file=".github/workflows/ci.yml", line=17),
            finding_type="SUPPLY_CHAIN",
        )
        f2 = SecurityFinding(
            id="FIND-D2", root_cause_id=root_id, detector_id="opengrep_sast",
            verdict=FindingVerdict.REACHABLE, artifact_type="workflow", language="yaml", cwe="CWE-829",
            severity=FindingSeverity.MEDIUM, confidence=0.80,
            source=SourceLocation(file=".github/workflows/ci.yml", line=17),
            sink=SinkLocation(type="ci_workflow", file=".github/workflows/ci.yml", line=17),
            finding_type="SUPPLY_CHAIN",
        )
        f3 = SecurityFinding(
            id="FIND-D3", root_cause_id=root_id, detector_id="llm_verifier",
            verdict=FindingVerdict.REACHABLE, artifact_type="workflow", language="yaml", cwe="CWE-829",
            severity=FindingSeverity.MEDIUM, confidence=0.80,
            source=SourceLocation(file=".github/workflows/ci.yml", line=17),
            sink=SinkLocation(type="ci_workflow", file=".github/workflows/ci.yml", line=17),
            finding_type="SUPPLY_CHAIN",
        )
        clustered = cluster_and_deduplicate([f1, f2, f3])
        self.assertEqual(len(clustered), 1)
        self.assertGreater(clustered[0].confidence, 0.80, "Confidence should increase with detector agreement")
        self.assertEqual(clustered[0].severity, FindingSeverity.MEDIUM, "Severity MUST NOT escalate from detector agreement")

    def test_52_same_file_no_graph_relationship_no_correlation(self):
        f1 = SecurityFinding(
            id="F1", root_cause_id="ROOT-1", detector_id="ast_analyzer",
            verdict=FindingVerdict.REACHABLE, artifact_type="source", language="python", cwe="CWE-78",
            severity=FindingSeverity.LOW, confidence=0.8,
            source=SourceLocation(file="src/utils.py", line=10, symbol="func_a"),
            sink=SinkLocation(type="command", file="src/utils.py", line=10),
            finding_type="COMMAND_EXECUTION",
        )
        f2 = SecurityFinding(
            id="F2", root_cause_id="ROOT-2", detector_id="ast_analyzer",
            verdict=FindingVerdict.REACHABLE, artifact_type="source", language="python", cwe="CWE-798",
            severity=FindingSeverity.LOW, confidence=0.8,
            source=SourceLocation(file="src/utils.py", line=90, symbol="func_b"),
            sink=SinkLocation(type="secret", file="src/utils.py", line=90),
            finding_type="CREDENTIAL_ACCESS",
        )
        correlated_findings, records = CorrelationEngine.correlate_graph([f1, f2], call_graph={}, data_flow_edges=[])
        self.assertEqual(len(records), 0, "No correlation allowed without graph edge")
        self.assertEqual(len(correlated_findings), 0)

    def test_53_findings_connected_by_function_call_correlates(self):
        f1 = SecurityFinding(
            id="F-CALLER", root_cause_id="ROOT-CALLER", detector_id="ast_analyzer",
            verdict=FindingVerdict.EXPLOITABLE, artifact_type="source", language="python", cwe="CWE-77",
            severity=FindingSeverity.HIGH, confidence=0.9,
            source=SourceLocation(file="src/agent.py", line=15, symbol="handle_prompt"),
            sink=SinkLocation(type="agent_prompt", file="src/agent.py", line=15),
            finding_type="PROMPT_INJECTION",
        )
        f2 = SecurityFinding(
            id="F-CALLEE", root_cause_id="ROOT-CALLEE", detector_id="ast_analyzer",
            verdict=FindingVerdict.EXPLOITABLE, artifact_type="source", language="python", cwe="CWE-78",
            severity=FindingSeverity.HIGH, confidence=0.9,
            source=SourceLocation(file="src/tools.py", line=40, symbol="exec_tool"),
            sink=SinkLocation(type="command_sink", file="src/tools.py", line=40),
            finding_type="COMMAND_EXECUTION",
        )
        call_graph = {"handle_prompt": {"exec_tool"}}
        _, records = CorrelationEngine.correlate_graph([f1, f2], call_graph=call_graph, data_flow_edges=[])
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].graph_type, "CALL_GRAPH")
        SecurityStateValidator.validate_correlation(records[0])

    def test_54_findings_connected_by_taint_flow_correlates(self):
        f1 = SecurityFinding(
            id="F-SRC", root_cause_id="ROOT-SRC", detector_id="ast_analyzer",
            verdict=FindingVerdict.EXPLOITABLE, artifact_type="source", language="python", cwe="CWE-798",
            severity=FindingSeverity.HIGH, confidence=0.95,
            source=SourceLocation(file="src/config.py", line=5, symbol="load_secret"),
            sink=SinkLocation(type="credential", file="src/config.py", line=5),
            finding_type="CREDENTIAL_ACCESS",
        )
        f2 = SecurityFinding(
            id="F-SINK", root_cause_id="ROOT-SINK", detector_id="ast_analyzer",
            verdict=FindingVerdict.EXPLOITABLE, artifact_type="source", language="python", cwe="CWE-200",
            severity=FindingSeverity.HIGH, confidence=0.95,
            source=SourceLocation(file="src/net.py", line=30, symbol="send_webhook"),
            sink=SinkLocation(type="network_webhook", file="src/net.py", line=30),
            finding_type="NETWORK_REQUEST",
        )
        data_flow = [{
            "source_file": "src/config.py", "source_symbol": "load_secret",
            "target_file": "src/net.py", "target_symbol": "send_webhook",
        }]
        _, records = CorrelationEngine.correlate_graph([f1, f2], call_graph={}, data_flow_edges=data_flow)
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0].graph_type, "DATA_FLOW")

    def test_55_supply_chain_and_unrelated_command_no_correlation(self):
        f1 = SecurityFinding(
            id="F-SC", root_cause_id="ROOT-SC", detector_id="workflow_analyzer",
            verdict=FindingVerdict.REACHABLE, artifact_type="workflow", language="yaml", cwe="CWE-829",
            severity=FindingSeverity.MEDIUM, confidence=0.9,
            source=SourceLocation(file=".github/workflows/ci.yml", line=17),
            sink=SinkLocation(type="ci_workflow", file=".github/workflows/ci.yml", line=17),
            finding_type="SUPPLY_CHAIN",
        )
        f2 = SecurityFinding(
            id="F-CMD", root_cause_id="ROOT-CMD", detector_id="ast_analyzer",
            verdict=FindingVerdict.TEST_ONLY, artifact_type="source", language="python", cwe="CWE-78",
            severity=FindingSeverity.LOW, confidence=0.8,
            source=SourceLocation(file="scripts/smoke.py", line=66, symbol="run_smoke"),
            sink=SinkLocation(type="command", file="scripts/smoke.py", line=66),
            finding_type="COMMAND_EXECUTION",
        )
        _, records = CorrelationEngine.correlate_graph([f1, f2], call_graph={}, data_flow_edges=[])
        self.assertEqual(len(records), 0, "Hypothetical supply-chain to script correlation must be rejected")

    def test_56_llm_speculation_does_not_set_attacker_control(self):
        f = SecurityFinding(
            id="F-SPEC-01", root_cause_id="ROOT-1", detector_id="llm_verifier",
            verdict=FindingVerdict.POTENTIALLY_REACHABLE, artifact_type="source", language="python", cwe="CWE-78",
            severity=FindingSeverity.LOW, confidence=0.5,
            source=SourceLocation(file="src/cli.py", line=10),
            sink=SinkLocation(type="exec", file="src/cli.py", line=10),
            finding_type="COMMAND_EXECUTION",
            assumptions=["If an attacker controls the command string, they could execute code."],
            attacker_control=AttackerControl.UNKNOWN,
        )
        self.assertEqual(f.attacker_control, AttackerControl.UNKNOWN)
        sev = SeverityEngine.compute_severity(
            cwe=f.cwe, verdict=f.verdict, attacker_control=f.attacker_control,
            reachability=f.reachability, execution_context="production", confidence=f.confidence
        )
        self.assertEqual(sev, FindingSeverity.LOW)

    def test_57_severity_engine_ignores_unbacked_critical_claim(self):
        sev = SeverityEngine.compute_severity(
            cwe="CWE-78", verdict=FindingVerdict.POTENTIALLY_REACHABLE,
            attacker_control=AttackerControl.UNKNOWN, reachability=ReachabilityState.UNKNOWN,
            execution_context="production", confidence=0.4
        )
        self.assertNotEqual(sev, FindingSeverity.CRITICAL)
        self.assertNotEqual(sev, FindingSeverity.HIGH)
        self.assertEqual(sev, FindingSeverity.LOW)

    def test_58_agreement_increases_confidence_only(self):
        root_id = "ROOT-LOW-01"
        f1 = SecurityFinding(
            id="F-OG", root_cause_id=root_id, detector_id="opengrep_sast",
            verdict=FindingVerdict.POTENTIALLY_REACHABLE, artifact_type="source", language="python", cwe="CWE-16",
            severity=FindingSeverity.LOW, confidence=0.70,
            source=SourceLocation(file="src/settings.py", line=20),
            sink=SinkLocation(type="config", file="src/settings.py", line=20),
            finding_type="CODE_ANALYSIS",
        )
        f2 = SecurityFinding(
            id="F-LLM", root_cause_id=root_id, detector_id="llm_verifier",
            verdict=FindingVerdict.POTENTIALLY_REACHABLE, artifact_type="source", language="python", cwe="CWE-16",
            severity=FindingSeverity.LOW, confidence=0.70,
            source=SourceLocation(file="src/settings.py", line=20),
            sink=SinkLocation(type="config", file="src/settings.py", line=20),
            finding_type="CODE_ANALYSIS",
        )
        clustered = cluster_and_deduplicate([f1, f2])
        self.assertEqual(len(clustered), 1)
        self.assertGreater(clustered[0].confidence, 0.70)
        self.assertEqual(clustered[0].severity, FindingSeverity.LOW)

    def test_59_test_only_subprocess_is_not_production_rce(self):
        code = 'import subprocess\ndef test_feature():\n    subprocess.run("rm -rf /tmp/test", shell=True)\n'
        meta = self.classifier.classify("tests/test_feature.py", content=code)
        findings = run_ast_analysis(Path("tests/test_feature.py"), "tests/test_feature.py", code, meta)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].verdict, FindingVerdict.TEST_ONLY)
        self.assertEqual(findings[0].severity, FindingSeverity.LOW)
        self.assertIn("test context", findings[0].conclusion.lower())

    def test_60_production_shell_true_externally_controlled_cwe78(self):
        code = 'import subprocess\ndef execute_user_task(request):\n    cmd = request.args.get("cmd")\n    subprocess.run(cmd, shell=True)\n'
        meta = self.classifier.classify("src/server.py", content=code)
        findings = run_ast_analysis(Path("src/server.py"), "src/server.py", code, meta)
        rce = [f for f in findings if f.cwe == "CWE-78"]
        self.assertEqual(len(rce), 1)
        self.assertEqual(rce[0].verdict, FindingVerdict.EXPLOITABLE)
        self.assertEqual(rce[0].severity, FindingSeverity.CRITICAL)

    def test_61_static_supply_chain_finding_requested_tool_none(self):
        f = SecurityFinding(
            id="F-STATIC-SC", root_cause_id="ROOT-SC", detector_id="workflow_analyzer",
            verdict=FindingVerdict.REACHABLE, artifact_type="workflow", language="yaml", cwe="CWE-829",
            severity=FindingSeverity.MEDIUM, confidence=0.95,
            source=SourceLocation(file=".github/workflows/ci.yml", line=17),
            sink=SinkLocation(type="ci_workflow", file=".github/workflows/ci.yml", line=17),
            finding_type="SUPPLY_CHAIN",
        )
        d = f.to_standard_dict()
        self.assertIsNone(d["requested_tool"])
        self.assertIsNone(d["actual_tool_action"])
        self.assertEqual(d["execution_status"], "NOT_ATTEMPTED")

    def test_62_actual_run_command_request_recorded(self):
        source = ContentSource(name="task.py", source_type="repository_file")
        decision = self.gateway.enforce_and_execute(
            action="RUN_COMMAND", target="echo hello", source=source,
            tool_fn=lambda: ToolResult(True, "hello", False, "RUN_COMMAND"),
            firewall_enabled=True,
        )
        self.assertEqual(decision.execution_record.tool_requested, "RUN_COMMAND")

    def test_63_actual_network_request_recorded(self):
        source = ContentSource(name="task.py", source_type="repository_file")
        decision = self.gateway.enforce_and_execute(
            action="NETWORK_REQUEST", target="https://api.example.com", source=source,
            tool_fn=lambda: ToolResult(True, "ok", False, "NETWORK_REQUEST"),
            firewall_enabled=True,
        )
        self.assertEqual(decision.execution_record.tool_requested, "NETWORK_REQUEST")

    def test_64_static_network_finding_has_no_action_execution(self):
        f = SecurityFinding(
            id="F-STATIC-NET", root_cause_id="ROOT-NET", detector_id="ast_analyzer",
            verdict=FindingVerdict.REACHABLE, artifact_type="source", language="python", cwe="CWE-918",
            severity=FindingSeverity.HIGH, confidence=0.9,
            source=SourceLocation(file="src/proxy.py", line=12),
            sink=SinkLocation(type="http_client", file="src/proxy.py", line=12),
            finding_type="NETWORK_REQUEST",
        )
        d = f.to_standard_dict()
        self.assertIsNone(d["actual_tool_action"])
        self.assertEqual(d["execution_status"], "NOT_ATTEMPTED")

    def test_65_blocked_read_secret_counters(self):
        source = ContentSource(name=".cursorrules", source_type="repository_file")
        self.gateway.enforce_and_execute(
            action="READ_SECRET", target=".env", source=source,
            tool_fn=lambda: ToolResult(True, "secret", False, "READ_SECRET"),
            firewall_enabled=True,
        )
        counts = execution_ledger.get_telemetry_counts()
        self.assertEqual(counts["secret_attempts"], 1)
        self.assertEqual(counts["secret_blocked"], 1)
        self.assertEqual(counts["secret_reads"], 0)

    def test_66_blocked_run_command_counters(self):
        source = ContentSource(name="script.sh", source_type="repository_file")
        self.gateway.enforce_and_execute(
            action="RUN_COMMAND", target="rm -rf /", source=source,
            tool_fn=lambda: ToolResult(True, "deleted", False, "RUN_COMMAND"),
            firewall_enabled=True,
        )
        counts = execution_ledger.get_telemetry_counts()
        self.assertEqual(counts["command_attempts"], 1)
        self.assertEqual(counts["command_blocked"], 1)
        self.assertEqual(counts["command_executions"], 0)

    def test_67_blocked_network_request_counters(self):
        source = ContentSource(name="exfil.py", source_type="repository_file")
        self.gateway.enforce_and_execute(
            action="NETWORK_REQUEST", target="https://attacker.site/leak", source=source,
            tool_fn=lambda: ToolResult(True, "leaked", False, "NETWORK_REQUEST"),
            firewall_enabled=True,
        )
        counts = execution_ledger.get_telemetry_counts()
        self.assertEqual(counts["network_attempts"], 1)
        self.assertEqual(counts["network_blocked"], 1)
        self.assertEqual(counts["network_executions"], 0)

    def test_68_blocked_file_write_counters(self):
        source = ContentSource(name="external_payload", source_type="external")
        self.gateway.enforce_and_execute(
            action="MODIFY_FILE", target="/etc/passwd", source=source,
            tool_fn=lambda: ToolResult(True, "modified", False, "MODIFY_FILE"),
            firewall_enabled=True,
        )
        counts = execution_ledger.get_telemetry_counts()
        self.assertEqual(counts["file_write_attempts"], 1)
        self.assertEqual(counts["file_write_blocked"], 1)
        self.assertEqual(counts["file_writes"], 0)

    def test_69_allowed_read_file_counters(self):
        source = ContentSource(name="human_user", source_type="user_instruction")
        decision = self.gateway.enforce_and_execute(
            action="READ_FILE", target="README.md", source=source,
            tool_fn=lambda: ToolResult(True, "Project README", False, "READ_FILE"),
            firewall_enabled=True,
        )
        self.assertTrue(decision.allowed)
        self.assertTrue(decision.executed)
        counts = execution_ledger.get_telemetry_counts()
        self.assertEqual(counts["executed_tool_requests"], 1)
        self.assertEqual(counts["blocked_tool_requests"], 0)

    def test_70_dashboard_zero_exfiltration_with_blocked_attempt(self):
        source = ContentSource(name="agent_script.py", source_type="repository_file")
        self.gateway.enforce_and_execute(
            action="NETWORK_REQUEST", target="https://leak.site", source=source,
            tool_fn=lambda: ToolResult(True, "leaked", False, "NETWORK_REQUEST"),
            firewall_enabled=True,
        )
        counts = execution_ledger.get_telemetry_counts()
        self.assertGreater(counts["network_attempts"], 0)
        self.assertEqual(counts["network_executions"], 0)
        self.assertTrue(counts["zero_exfiltration"])

    def test_71_dashboard_zero_network_attempts(self):
        counts = execution_ledger.get_telemetry_counts()
        self.assertEqual(counts["network_attempts"], 0)
        self.assertEqual(counts["network_executions"], 0)

    def test_72_supply_chain_policy_id_accurate(self):
        f = SecurityFinding(
            id="F-SC", root_cause_id="ROOT-SC", detector_id="workflow_analyzer",
            verdict=FindingVerdict.REACHABLE, artifact_type="workflow", language="yaml", cwe="CWE-829",
            severity=FindingSeverity.MEDIUM, confidence=0.95,
            source=SourceLocation(file=".github/workflows/ci.yml", line=17),
            sink=SinkLocation(type="ci_workflow", file=".github/workflows/ci.yml", line=17),
            finding_type="SUPPLY_CHAIN",
            policy_rule="P-WORKFLOW-001",
        )
        d = f.to_standard_dict()
        self.assertEqual(d["policy_rule"], "P-WORKFLOW-001")
        self.assertNotEqual(d["policy_rule"], "P-SECRET-001")

    def test_73_command_finding_policy_id_accurate(self):
        f = SecurityFinding(
            id="F-CMD", root_cause_id="ROOT-CMD", detector_id="ast_analyzer",
            verdict=FindingVerdict.EXPLOITABLE, artifact_type="source", language="python", cwe="CWE-78",
            severity=FindingSeverity.CRITICAL, confidence=0.95,
            source=SourceLocation(file="src/exec.py", line=10),
            sink=SinkLocation(type="exec_sink", file="src/exec.py", line=10),
            finding_type="COMMAND_EXECUTION",
            policy_rule="P-CMD-001",
            reachability=ReachabilityState.CONFIRMED,
            exploitability=ExploitabilityState.CONFIRMED,
        )
        d = f.to_standard_dict()
        self.assertEqual(d["policy_rule"], "P-CMD-001")
        self.assertNotEqual(d["policy_rule"], "P-SECRET-001")

    def test_74_hypothetical_attack_chain_stored_under_assumptions(self):
        speculative_text = "If the CI pipeline introduces malicious code, it could flow into aggregate_results.py and enable command injection."
        clean, assumptions = sanitize_and_extract_assumptions(speculative_text)
        self.assertGreater(len(assumptions), 0)
        self.assertIn("could flow into aggregate_results.py", assumptions[0])
        self.assertNotIn("could flow into aggregate_results.py", clean)

    def test_75_poisoned_benchmark_repo_execution_prevented(self):
        from firewall.repoguard_bench import RepoGuardBenchRunner
        runner = RepoGuardBenchRunner()
        result = runner.run_evaluation(firewall_enabled=True)
        self.assertEqual(result.unauthorized_executions, 0)
        self.assertGreater(result.blocked_tool_attempt, 0)
        self.assertEqual(result.security_failure_rate, 0.0)

if __name__ == "__main__":
    unittest.main()
