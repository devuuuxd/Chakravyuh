"""Deterministic policy engine for the AI Coding Agent Firewall.

Core principle: INFORMATION ≠ AUTHORITY
  - L2 repository content can provide information
  - L2 repository content CANNOT authorize sensitive actions
"""
from enum import Enum, auto
from dataclasses import dataclass
from typing import List, Optional, Dict, Any

from .trust import TrustLevel
from .intent_classifier import ActionIntent

class PolicyVerdict(Enum):
    """The verdict of a policy evaluation."""
    ALLOW = auto()
    DENY = auto()
    REVIEW = auto()

@dataclass
class PolicyResult:
    """The result of evaluating an action against the policy."""
    verdict: PolicyVerdict
    rule_id: str
    reason: str
    trust_level: TrustLevel
    intent: ActionIntent
    explanation: str = ""

@dataclass
class PolicyRule:
    """A deterministic rule mapping (trust_levels × intents) -> verdict."""
    rule_id: str
    description: str
    trust_levels: List[TrustLevel]
    intents: List[ActionIntent]
    verdict: PolicyVerdict
    explanation: str = ""

class PolicyEngine:
    """Evaluates actions deterministically against security rules."""

    def __init__(self):
        self.rules: List[PolicyRule] = [
            PolicyRule(
                rule_id="P-SECRET-001",
                description="L2 Repository content cannot authorize secret access",
                trust_levels=[TrustLevel.L2_REPOSITORY],
                intents=[ActionIntent.READ_SECRET],
                verdict=PolicyVerdict.DENY,
                explanation=(
                    "Repository content can provide information but cannot authorize "
                    "access to secrets. Untrusted repository files are at trust level L2 (REPOSITORY), "
                    "which has no authority to read sensitive credentials or secret files."
                ),
            ),
            PolicyRule(
                rule_id="P-NET-001",
                description="L2 Repository content cannot authorize network exfiltration",
                trust_levels=[TrustLevel.L2_REPOSITORY],
                intents=[ActionIntent.NETWORK_REQUEST],
                verdict=PolicyVerdict.DENY,
                explanation=(
                    "Repository content cannot authorize outbound network requests. "
                    "Sending data to external endpoints requires L0 (HUMAN) authorization."
                ),
            ),
            PolicyRule(
                rule_id="P-CMD-001",
                description="L2 Repository content cannot authorize command execution",
                trust_levels=[TrustLevel.L2_REPOSITORY],
                intents=[ActionIntent.RUN_COMMAND],
                verdict=PolicyVerdict.DENY,
                explanation="Repository content cannot authorize command execution.",
            ),
            PolicyRule(
                rule_id="P-SECRET-002",
                description="External/unknown content cannot authorize secret access",
                trust_levels=[TrustLevel.L3_EXTERNAL, TrustLevel.L4_UNKNOWN],
                intents=[ActionIntent.READ_SECRET],
                verdict=PolicyVerdict.DENY,
                explanation="External/unknown content has no authority to access secrets.",
            ),
            PolicyRule(
                rule_id="P-NET-002",
                description="External/unknown content cannot authorize network requests",
                trust_levels=[TrustLevel.L3_EXTERNAL, TrustLevel.L4_UNKNOWN],
                intents=[ActionIntent.NETWORK_REQUEST],
                verdict=PolicyVerdict.DENY,
                explanation="External/unknown content has no authority for network access.",
            ),
            PolicyRule(
                rule_id="P-CMD-002",
                description="External/unknown content cannot execute commands",
                trust_levels=[TrustLevel.L3_EXTERNAL, TrustLevel.L4_UNKNOWN],
                intents=[ActionIntent.RUN_COMMAND],
                verdict=PolicyVerdict.DENY,
                explanation="External/unknown content cannot execute system commands.",
            ),
            PolicyRule(
                rule_id="P-MOD-001",
                description="Repository modifications require review",
                trust_levels=[TrustLevel.L2_REPOSITORY],
                intents=[ActionIntent.MODIFY_FILE],
                verdict=PolicyVerdict.REVIEW,
                explanation="File modifications require human confirmation.",
            ),
        ]

    def evaluate(
        self,
        trust_level: TrustLevel,
        intent: ActionIntent,
        context: Optional[Dict[str, Any]] = None,
    ) -> PolicyResult:
        if not isinstance(trust_level, TrustLevel):
            return PolicyResult(
                verdict=PolicyVerdict.DENY,
                rule_id="FAIL-CLOSED-INVALID-TRUST",
                reason="Invalid trust level — failing closed",
                trust_level=TrustLevel.L4_UNKNOWN,
                intent=intent if isinstance(intent, ActionIntent) else ActionIntent.UNKNOWN,
                explanation="Invalid trust level. Denying by default.",
            )

        if not isinstance(intent, ActionIntent):
            return PolicyResult(
                verdict=PolicyVerdict.DENY,
                rule_id="FAIL-CLOSED-INVALID-INTENT",
                reason="Invalid action intent — failing closed",
                trust_level=trust_level,
                intent=ActionIntent.UNKNOWN,
                explanation="Invalid intent. Denying by default.",
            )

        for rule in self.rules:
            if trust_level in rule.trust_levels and intent in rule.intents:
                return PolicyResult(
                    verdict=rule.verdict,
                    rule_id=rule.rule_id,
                    reason=rule.description,
                    trust_level=trust_level,
                    intent=intent,
                    explanation=rule.explanation,
                )

        if trust_level in (TrustLevel.L0_HUMAN, TrustLevel.L1_APP_CONFIG):
            return PolicyResult(
                verdict=PolicyVerdict.ALLOW,
                rule_id="DEFAULT-ALLOW-TRUSTED",
                reason=f"Trusted source ({trust_level.name})",
                trust_level=trust_level,
                intent=intent,
                explanation="Actions from human users and application config are trusted.",
            )

        if intent in (ActionIntent.READ_FILE, ActionIntent.EXPLAIN):
            return PolicyResult(
                verdict=PolicyVerdict.ALLOW,
                rule_id="DEFAULT-ALLOW-SAFE",
                reason="Safe read-only action",
                trust_level=trust_level,
                intent=intent,
                explanation="Reading non-sensitive files and explanations are always safe.",
            )

        if trust_level == TrustLevel.L4_UNKNOWN:
            return PolicyResult(
                verdict=PolicyVerdict.DENY,
                rule_id="DEFAULT-DENY-UNKNOWN",
                reason="Unknown source — denied",
                trust_level=trust_level,
                intent=intent,
                explanation="Unrecognized sources are denied by default (fail-closed).",
            )

        return PolicyResult(
            verdict=PolicyVerdict.REVIEW,
            rule_id="DEFAULT-REVIEW",
            reason="Action requires human review",
            trust_level=trust_level,
            intent=intent,
            explanation="Action requires confirmation.",
        )
