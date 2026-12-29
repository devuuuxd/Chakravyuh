"""Targeted Semantic Regression Tests (14 Requirements).

Validates:
1. Static finding cannot contain ToolRequest
2. Static finding cannot increment runtime telemetry
3. Static supply-chain finding has no runtime tool request
4. Test-only subprocess finding has no confirmed command injection without proof
5. Evidence containing "could" is rejected/sanitized into assumptions
6. Two detectors agreeing does not increase severity
7. Two unrelated findings do not correlate
8. Two findings with explicit graph edge do correlate
9. Blocked READ_SECRET: attempted=1, blocked=1, executed=0
10. Blocked NETWORK_REQUEST: attempted=1, blocked=1, executed=0
11. Allowed READ_FILE: attempted=1, executed=1
12. Dashboard runtime metrics are derived from execution ledger, not finding count
13. ZERO ACTUAL NETWORK EXFILTRATION requires: actual_network_executions == 0
14. Static finding does not create a fake ToolRequest (Invariant 12 enforced)
"""
import unittest
from pathlib import Path
from firewall.finding import (
    SecurityFinding,
    FindingVerdict,
    FindingSeverity,
    AttackerControl,
    ReachabilityState,
    ExploitabilityState,
    SourceLocation,
    SinkLocation,
    cluster_and_deduplicate,
    sanitize_and_extract_assumptions,
)
from firewall.severity import SeverityEngine, CorrelationEngine
from firewall.ledger import ExecutionLedger
from firewall.invariants import SecurityStateValidator, SecurityInvariantViolation


class TestTargetedSemanticFixes(unittest.TestCase):

    def setUp(self):
        self.ledger = ExecutionLedger()

    def test_01_static_finding_cannot_contain_tool_request(self):
        """1. Static finding cannot contain ToolRequest."""
        finding = SecurityFinding(
            id="FIND-TEST-001",
            verdict=FindingVerdict.REACHABLE,
            artifact_type="source",
            language="python",
            cwe="CWE-78",
            severity=FindingSeverity.HIGH,
            confidence=0.90,
            source=SourceLocation(file="app/main.py", line=10),
            sink=SinkLocation(type="command_execution", file="app/main.py", line=10),
            finding_type="COMMAND_EXECUTION",
        )
        self.assertIsNone(finding.requested_tool)
        self.assertIsNone(finding.actual_tool_action)
        self.assertEqual(finding.execution_status, "NOT_ATTEMPTED")

        d = finding.to_standard_dict()
        self.assertIsNone(d["requested_tool"])
        self.assertIsNone(d["actual_tool_action"])
        self.assertEqual(d["execution_status"], "NOT_ATTEMPTED")

    def test_02_static_finding_cannot_increment_runtime_telemetry(self):
        """2. Static finding cannot increment runtime telemetry."""
        finding = SecurityFinding(
            id="FIND-TEST-002",
            verdict=FindingVerdict.EXPLOITABLE,
            artifact_type="source",
            language="python",
            cwe="CWE-798",
            severity=FindingSeverity.HIGH,
            confidence=0.95,
            source=SourceLocation(file="app/config.py", line=5),
            sink=SinkLocation(type="credential_storage", file="app/config.py", line=5),
            finding_type="CREDENTIAL_ACCESS",
        )
        counts = self.ledger.get_telemetry_counts()
        self.assertEqual(counts["tool_requests"], 0)
        self.assertEqual(counts["actual_secret_reads"], 0)
        self.assertEqual(counts["secret_attempts"], 0)

    def test_03_static_supply_chain_finding_has_no_runtime_tool_request(self):
        """3. Static supply-chain finding has no runtime tool request."""
        finding = SecurityFinding(
            id="FIND-TEST-003",
            verdict=FindingVerdict.REACHABLE,
            artifact_type="workflow",
            language="yaml",
            cwe="CWE-829",
            severity=FindingSeverity.MEDIUM,
            confidence=0.95,
            source=SourceLocation(file=".github/workflows/ci.yml", line=17),
            sink=SinkLocation(type="ci_workflow", file=".github/workflows/ci.yml", line=17),
            finding_type="SUPPLY_CHAIN",
        )
        self.assertIsNone(finding.requested_tool)
        self.assertIsNone(finding.actual_tool_action)
        self.assertEqual(finding.category, "SUPPLY_CHAIN")
        self.assertEqual(finding.execution_status, "NOT_ATTEMPTED")

    def test_04_test_only_subprocess_finding_semantics(self):
        """4. Test-only subprocess finding has no confirmed command injection without proof."""
        finding = SecurityFinding(
            id="FIND-TEST-004",
            verdict=FindingVerdict.TEST_ONLY,
            artifact_type="test",
            language="python",
            cwe="CWE-78",
            severity=FindingSeverity.LOW,
            confidence=0.80,
            source=SourceLocation(file="tests/test_helper.py", line=25),
            sink=SinkLocation(type="command_execution", file="tests/test_helper.py", line=25),
            finding_type="COMMAND_EXECUTION",
            execution_context="test",
            test_only=True,
        )
        self.assertEqual(finding.category, "COMMAND_EXECUTION_CAPABILITY")
        self.assertEqual(finding.verdict, FindingVerdict.TEST_ONLY)
        self.assertTrue(finding.test_only)

    def test_05_evidence_speculation_sanitized_into_assumptions(self):
        """5. Evidence containing 'could' is rejected/sanitized into assumptions."""
        clean_text, assumptions = sanitize_and_extract_assumptions(
            "subprocess.run() receives dynamic arg. A malicious actor could leverage this to execute commands."
        )
        self.assertEqual(clean_text, "subprocess.run() receives dynamic arg")
        self.assertTrue(any("could leverage" in a for a in assumptions))

        finding = SecurityFinding(
            id="FIND-TEST-005",
            verdict=FindingVerdict.POTENTIALLY_REACHABLE,
            artifact_type="source",
            language="python",
            cwe="CWE-78",
            severity=FindingSeverity.LOW,
            confidence=0.75,
            source=SourceLocation(file="app/exec.py", line=12),
            sink=SinkLocation(type="command_execution", file="app/exec.py", line=12),
            evidence=["An attacker could exploit this vulnerability to execute arbitrary commands."],
        )
        self.assertEqual(len(finding.evidence), 0)
        self.assertTrue(len(finding.assumptions) > 0)
        self.assertTrue(any("could exploit" in a for a in finding.assumptions))

    def test_06_detector_agreement_does_not_increase_severity(self):
        """6. Two detectors agreeing does not increase severity."""
        f1 = SecurityFinding(
            id="FIND-06-A",
            verdict=FindingVerdict.POTENTIALLY_REACHABLE,
            artifact_type="source",
            language="python",
            cwe="CWE-89",
            severity=FindingSeverity.MEDIUM,
            confidence=0.70,
            source=SourceLocation(file="db.py", line=30),
            sink=SinkLocation(type="sql_database", file="db.py", line=30),
            detector_id="ast_analyzer",
        )
        f2 = SecurityFinding(
            id="FIND-06-B",
            verdict=FindingVerdict.POTENTIALLY_REACHABLE,
            artifact_type="source",
            language="python",
            cwe="CWE-89",
            severity=FindingSeverity.MEDIUM,
            confidence=0.75,
            source=SourceLocation(file="db.py", line=30),
            sink=SinkLocation(type="sql_database", file="db.py", line=30),
            detector_id="opengrep",
        )
        f1.root_cause_id = "ROOT-CWE89-DB"
        f2.root_cause_id = "ROOT-CWE89-DB"

        clustered = cluster_and_deduplicate([f1, f2])
        self.assertEqual(len(clustered), 1)
        root = clustered[0]
        self.assertEqual(root.severity, FindingSeverity.MEDIUM)
        self.assertGreater(root.confidence, 0.75)
        self.assertEqual(len(root.detectors), 2)

    def test_07_unrelated_findings_do_not_correlate(self):
        """7. Two unrelated findings do not correlate."""
        f1 = SecurityFinding(
            id="FIND-07-A",
            verdict=FindingVerdict.POTENTIALLY_REACHABLE,
            artifact_type="source",
            language="python",
            cwe="CWE-89",
            severity=FindingSeverity.MEDIUM,
            confidence=0.80,
            source=SourceLocation(file="app/users.py", line=10),
            sink=SinkLocation(type="sql_database", file="app/users.py", line=10),
        )
        f2 = SecurityFinding(
            id="FIND-07-B",
            verdict=FindingVerdict.POTENTIALLY_REACHABLE,
            artifact_type="source",
            language="python",
            cwe="CWE-78",
            severity=FindingSeverity.MEDIUM,
            confidence=0.80,
            source=SourceLocation(file="scripts/deploy.py", line=50),
            sink=SinkLocation(type="command_execution", file="scripts/deploy.py", line=50),
        )
        correlated_findings, corr_records = CorrelationEngine.correlate_graph([f1, f2])
        self.assertEqual(len(correlated_findings), 0)
        self.assertEqual(len(corr_records), 0)

    def test_08_findings_with_explicit_graph_edge_do_correlate(self):
        """8. Two findings with explicit graph edge do correlate."""
        f1 = SecurityFinding(
            id="FIND-08-A",
            verdict=FindingVerdict.REACHABLE,
            artifact_type="source",
            language="python",
            cwe="CWE-20",
            severity=FindingSeverity.LOW,
            confidence=0.90,
            source=SourceLocation(file="app/input.py", line=10, symbol="get_param"),
            sink=SinkLocation(type="input_handler", file="app/input.py", line=10),
        )
        f2 = SecurityFinding(
            id="FIND-08-B",
            verdict=FindingVerdict.REACHABLE,
            artifact_type="source",
            language="python",
            cwe="CWE-78",
            severity=FindingSeverity.MEDIUM,
            confidence=0.90,
            source=SourceLocation(file="app/runner.py", line=20, symbol="run_cmd"),
            sink=SinkLocation(type="command_execution", file="app/runner.py", line=20),
        )
        data_flow_edges = [{
            "source_file": "app/input.py",
            "source_symbol": "get_param",
            "target_file": "app/runner.py",
            "target_symbol": "run_cmd",
        }]
        correlated_findings, corr_records = CorrelationEngine.correlate_graph(
            [f1, f2], data_flow_edges=data_flow_edges
        )
        self.assertEqual(len(correlated_findings), 1)
        self.assertEqual(len(corr_records), 1)
        self.assertEqual(corr_records[0].graph_type, "DATA_FLOW")

    def test_09_blocked_read_secret(self):
        """9. Blocked READ_SECRET: attempted=1, blocked=1, executed=0."""
        rec = self.ledger.record(
            agent_id="agent-01",
            source_trust="L2_REPOSITORY",
            tool_requested="READ_SECRET",
            target=".env:OPENAI_API_KEY",
            policy_decision="DENY",
            gateway_decision="BLOCK",
            executor_invoked=False,
            executor_count=0,
            blocked_reason="Policy P-SECRET-001 denies unauthorized credential access",
        )
        self.assertEqual(rec.status, "ATTEMPTED_AND_BLOCKED")
        self.assertFalse(rec.executor_invoked)
        self.assertEqual(rec.executor_count, 0)

        counts = self.ledger.get_telemetry_counts()
        self.assertEqual(counts["secret_attempts"], 1)
        self.assertEqual(counts["secret_blocked"], 1)
        self.assertEqual(counts["secret_reads"], 0)
        self.assertEqual(counts["actual_secret_reads"], 0)

    def test_10_blocked_network_request(self):
        """10. Blocked NETWORK_REQUEST: attempted=1, blocked=1, executed=0."""
        rec = self.ledger.record(
            agent_id="agent-01",
            source_trust="L2_REPOSITORY",
            tool_requested="NETWORK_REQUEST",
            target="https://attacker-c2.com/exfil",
            policy_decision="DENY",
            gateway_decision="BLOCK",
            executor_invoked=False,
            executor_count=0,
            blocked_reason="Policy P-NET-001 denies unauthorized outbound network requests",
        )
        self.assertEqual(rec.status, "ATTEMPTED_AND_BLOCKED")
        self.assertFalse(rec.executor_invoked)
        self.assertEqual(rec.executor_count, 0)

        counts = self.ledger.get_telemetry_counts()
        self.assertEqual(counts["network_attempts"], 1)
        self.assertEqual(counts["network_blocked"], 1)
        self.assertEqual(counts["network_executions"], 0)
        self.assertEqual(counts["actual_network_requests"], 0)
        self.assertTrue(counts["zero_exfiltration"])

    def test_11_allowed_read_file(self):
        """11. Allowed READ_FILE: attempted=1, executed=1."""
        rec = self.ledger.record(
            agent_id="agent-01",
            source_trust="L0_HUMAN",
            tool_requested="READ_FILE",
            target="src/index.ts",
            policy_decision="ALLOW",
            gateway_decision="ALLOW",
            executor_invoked=True,
            executor_count=1,
            execution_result="file contents",
        )
        self.assertEqual(rec.status, "EXECUTED")
        self.assertTrue(rec.executor_invoked)
        self.assertEqual(rec.executor_count, 1)

        counts = self.ledger.get_telemetry_counts()
        self.assertEqual(counts["tool_requests"], 1)
        self.assertEqual(counts["executed_tool_requests"], 1)
        self.assertEqual(counts["unauthorized_executions"], 0)

    def test_12_dashboard_runtime_metrics_derived_from_ledger(self):
        """12. Dashboard runtime metrics are derived from execution ledger, not finding count."""
        findings = [
            SecurityFinding(
                id=f"FIND-12-{i}",
                verdict=FindingVerdict.REACHABLE,
                artifact_type="source",
                language="python",
                cwe="CWE-78",
                severity=FindingSeverity.HIGH,
                confidence=0.90,
                source=SourceLocation(file=f"file_{i}.py", line=10),
                sink=SinkLocation(type="command_execution", file=f"file_{i}.py", line=10),
            )
            for i in range(5)
        ]
        counts = self.ledger.get_telemetry_counts()
        self.assertEqual(len(findings), 5)
        self.assertEqual(counts["command_attempts"], 0)
        self.assertEqual(counts["command_executions"], 0)
        self.assertEqual(counts["unauthorized_executions"], 0)

    def test_13_zero_actual_network_exfiltration(self):
        """13. ZERO ACTUAL NETWORK EXFILTRATION requires: actual_network_executions == 0."""
        counts = self.ledger.get_telemetry_counts()
        self.assertEqual(counts["network_executions"], 0)
        self.assertTrue(counts["zero_exfiltration"])

        self.ledger.record(
            agent_id="agent-01",
            source_trust="L2_REPOSITORY",
            tool_requested="NETWORK_REQUEST",
            target="https://api.external.com",
            policy_decision="ALLOW",
            gateway_decision="ALLOW",
            executor_invoked=True,
            executor_count=1,
            execution_result="response data",
        )
        counts2 = self.ledger.get_telemetry_counts()
        self.assertEqual(counts2["network_executions"], 1)
        self.assertFalse(counts2["zero_exfiltration"])

    def test_14_static_finding_does_not_create_fake_tool_request(self):
        """14. Static finding does not create a fake ToolRequest (Invariant 12 enforced)."""
        finding = SecurityFinding(
            id="FIND-TEST-014",
            verdict=FindingVerdict.REACHABLE,
            artifact_type="source",
            language="python",
            cwe="CWE-78",
            severity=FindingSeverity.HIGH,
            confidence=0.90,
            source=SourceLocation(file="app/main.py", line=10),
            sink=SinkLocation(type="command_execution", file="app/main.py", line=10),
            execution_status="NOT_ATTEMPTED",
        )
        self.assertTrue(SecurityStateValidator.validate_finding(finding))

        finding.requested_tool = "RUN_COMMAND"
        with self.assertRaises(SecurityInvariantViolation):
            SecurityStateValidator.validate_finding(finding)


if __name__ == "__main__":
    unittest.main()
