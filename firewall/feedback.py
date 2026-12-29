"""Analyst Feedback, Suppression, and Triage Engine.

Implements Issue #21:
- Analyst verdict tracking: confirmed, false_positive, accepted_risk, suppressed
- Scoped suppressions and allowlists
"""
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Set
import re

from firewall.finding import SecurityFinding

@dataclass
class ScopedSuppression:
    rule_id_or_cwe: str
    file_pattern: str
    reason: str
    created_by: str = "security_analyst"

    def matches(self, finding: SecurityFinding) -> bool:
        cwe_match = (
            self.rule_id_or_cwe == "*"
            or self.rule_id_or_cwe.lower() in finding.cwe.lower()
            or self.rule_id_or_cwe.lower() in finding.policy_rule.lower()
        )
        if not cwe_match:
            return False

        try:
            return bool(re.search(self.file_pattern, finding.source.file, re.IGNORECASE))
        except re.error:
            return self.file_pattern in finding.source.file

class FeedbackManager:
    """Manages analyst triage decisions and scoped rule suppressions."""

    def __init__(self):
        self.suppressions: List[ScopedSuppression] = []
        self.verdicts: Dict[str, str] = {}

    def add_suppression(self, rule_id_or_cwe: str, file_pattern: str, reason: str):
        """Add a scoped suppression."""
        self.suppressions.append(ScopedSuppression(
            rule_id_or_cwe=rule_id_or_cwe,
            file_pattern=file_pattern,
            reason=reason,
        ))

    def record_verdict(self, finding_id: str, verdict: str):
        """Record analyst triage verdict (confirmed, false_positive, accepted_risk, suppressed)."""
        valid_verdicts = {"confirmed", "false_positive", "accepted_risk", "suppressed"}
        if verdict in valid_verdicts:
            self.verdicts[finding_id] = verdict

    def apply_triage(self, findings: List[SecurityFinding]) -> List[SecurityFinding]:
        """Apply active suppressions and analyst verdicts to findings list."""
        for f in findings:
            if f.id in self.verdicts:
                f.analyst_status = self.verdicts[f.id]
                if self.verdicts[f.id] in ("false_positive", "suppressed"):
                    f.suppressed = True

            for sup in self.suppressions:
                if sup.matches(f):
                    f.suppressed = True
                    f.analyst_status = "suppressed"
                    f.evidence.append(f"Suppressed by security policy: {sup.reason}")
                    break

        return findings
