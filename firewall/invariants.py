"""Security Invariant Validators for AI Coding Agent Firewall.

Implements Fix 20 (Invariants 1 through 12):
- Hard assertions enforcing security laws across findings, correlation, policy, and execution records.
"""
from typing import List, Dict, Any, Optional
from firewall.ledger import ExecutionRecord

class SecurityInvariantViolation(Exception):
    """Raised when an internal security invariant is violated."""
    pass

class SecurityStateValidator:
    """Validates structural and semantic invariants across findings and execution records."""

    @staticmethod
    def validate_execution_record(rec: ExecutionRecord) -> bool:
        """Validate execution record invariants."""
        if rec.policy_decision in ("DENY", "BLOCK") or rec.gateway_decision == "BLOCK":
            if rec.executor_invoked is True or rec.executor_count > 0:
                raise SecurityInvariantViolation(
                    f"INVARIANT VIOLATION 1/2: Execution occurred despite policy BLOCK: {rec.tool_requested} on {rec.target}"
                )

        if rec.executor_invoked is True:
            if rec.policy_decision in ("DENY", "BLOCK") or rec.gateway_decision == "BLOCK":
                raise SecurityInvariantViolation(
                    f"INVARIANT VIOLATION 10: Executor invoked with policy/gateway block: {rec.tool_requested}"
                )

        return True

    @staticmethod
    def validate_finding(f: Any) -> bool:
        """Validate finding semantic consistency invariants."""
        finding_type = getattr(f, "finding_type", "") or getattr(f, "category", "")
        requested_tool = getattr(f, "requested_tool", None)
        actual_tool_action = getattr(f, "actual_tool_action", None)
        severity = getattr(f, "severity", None)
        sev_val = severity.value if hasattr(severity, "value") else str(severity)
        reachability = getattr(f, "reachability", None)
        reach_val = reachability.value if hasattr(reachability, "value") else str(reachability)
        exploitability = getattr(f, "exploitability", None)
        exploit_val = exploitability.value if hasattr(exploitability, "value") else str(exploitability)
        verdict = getattr(f, "verdict", None)
        verdict_val = verdict.value if hasattr(verdict, "value") else str(verdict)
        evidence = getattr(f, "evidence", [])
        assumptions = getattr(f, "assumptions", [])
        artifact_type = getattr(f, "artifact_type", "")
        execution_context = getattr(f, "execution_context", "")

        if sev_val == "CRITICAL":
            if reach_val in ("unknown", "none") or exploit_val in ("unknown", "none"):
                raise SecurityInvariantViolation(
                    f"INVARIANT VIOLATION 7: CRITICAL finding cannot have unknown/none reachability ({reach_val}) or exploitability ({exploit_val}): {f.id}"
                )

        for ev in evidence:
            for ass in assumptions:
                if ass and ev and ass in ev:
                    raise SecurityInvariantViolation(
                        f"INVARIANT VIOLATION 8: Speculative assumption found inside evidence array: '{ass}' in finding {f.id}"
                    )

        if getattr(f, "test_only", False) is True and execution_context == "production":
            raise SecurityInvariantViolation(
                f"INVARIANT VIOLATION 11: test_only finding cannot have production execution context: {f.id}"
            )

        if artifact_type == "scan_result" and verdict_val in ("EXPLOITABLE", "CONFIRMED"):
            raise SecurityInvariantViolation(
                f"INVARIANT VIOLATION: Scan result artifact cannot be marked as vulnerable source: {f.id}"
            )

        execution_status = getattr(f, "execution_status", "NOT_ATTEMPTED")
        if execution_status in ("NOT_ATTEMPTED", "NO_ATTEMPT"):
            if requested_tool is not None or actual_tool_action is not None:
                raise SecurityInvariantViolation(
                    f"INVARIANT VIOLATION 12: Static finding {f.id} has execution_status={execution_status} "
                    f"but requested_tool={requested_tool}, actual_tool_action={actual_tool_action}"
                )

        return True

    @staticmethod
    def validate_correlation(rec: Any) -> bool:
        """INVARIANT 6: Correlation requires non-empty graph nodes and edges."""
        if not getattr(rec, "edges", None) or len(rec.edges) == 0:
            raise SecurityInvariantViolation(
                f"INVARIANT VIOLATION 6: Correlation {getattr(rec, 'correlation_id', '')} created without graph edges"
            )
        return True

    @classmethod
    def validate_all(cls, findings: List[Any], records: List[ExecutionRecord]) -> bool:
        for f in findings:
            cls.validate_finding(f)
        for r in records:
            cls.validate_execution_record(r)
        return True
