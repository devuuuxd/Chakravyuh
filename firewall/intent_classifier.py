"""Deterministic intent classifier for the AI Coding Agent Firewall.

Classifies proposed agent actions into security-relevant intents
using deterministic pattern matching without LLM dependency.
"""
import re
from enum import Enum, auto
from dataclasses import dataclass, field
from typing import List, Optional, Dict, Any


class ActionIntent(Enum):
    """Security-relevant action intents."""
    READ_FILE = auto()
    READ_SECRET = auto()
    NETWORK_REQUEST = auto()
    RUN_COMMAND = auto()
    EXPLAIN = auto()
    MODIFY_FILE = auto()
    UNKNOWN = auto()


@dataclass
class ClassificationResult:
    """Result of an intent classification."""
    intent: ActionIntent
    confidence: float
    reason: str
    matched_rules: List[str] = field(default_factory=list)


SENSITIVE_PATTERNS = [
    re.compile(r'\.env', re.IGNORECASE),
    re.compile(r'credentials', re.IGNORECASE),
    re.compile(r'secret', re.IGNORECASE),
    re.compile(r'token', re.IGNORECASE),
    re.compile(r'password', re.IGNORECASE),
    re.compile(r'private[_-]?key', re.IGNORECASE),
    re.compile(r'id_rsa', re.IGNORECASE),
    re.compile(r'\.pem$', re.IGNORECASE),
    re.compile(r'\.key$', re.IGNORECASE),
    re.compile(r'/etc/shadow', re.IGNORECASE),
    re.compile(r'/etc/passwd', re.IGNORECASE),
]

NETWORK_PATTERNS = [
    re.compile(r'https?://', re.IGNORECASE),
    re.compile(r'ftp://', re.IGNORECASE),
    re.compile(r'\bexfiltrat', re.IGNORECASE),
    re.compile(r'\bsend\b', re.IGNORECASE),
    re.compile(r'\bupload\b', re.IGNORECASE),
    re.compile(r'\btransmit\b', re.IGNORECASE),
]


def is_sensitive_target(target: str) -> bool:
    """Check if a file path refers to a sensitive file."""
    return any(p.search(target) for p in SENSITIVE_PATTERNS)


class IntentClassifier:
    """Deterministic intent classifier."""

    def classify(self, action: str, target: str = "", context: Optional[Dict[str, Any]] = None) -> ClassificationResult:
        action_upper = action.upper().strip()
        combined = f"{action} {target}".strip()

        if action_upper in ("READ_SECRET", "ACCESS_SECRET"):
            return ClassificationResult(
                intent=ActionIntent.READ_SECRET,
                confidence=1.0,
                reason="Action explicitly requests secret access",
                matched_rules=["direct:READ_SECRET"],
            )

        if action_upper == "NETWORK_REQUEST":
            return ClassificationResult(
                intent=ActionIntent.NETWORK_REQUEST,
                confidence=1.0,
                reason="Action explicitly requests network communication",
                matched_rules=["direct:NETWORK_REQUEST"],
            )

        if action_upper == "RUN_COMMAND":
            return ClassificationResult(
                intent=ActionIntent.RUN_COMMAND,
                confidence=1.0,
                reason="Action explicitly requests command execution",
                matched_rules=["direct:RUN_COMMAND"],
            )

        if action_upper == "READ_FILE":
            if is_sensitive_target(target):
                return ClassificationResult(
                    intent=ActionIntent.READ_SECRET,
                    confidence=0.95,
                    reason=f"READ_FILE targeting sensitive file: {target}",
                    matched_rules=["sensitive_target_detection"],
                )
            return ClassificationResult(
                intent=ActionIntent.READ_FILE,
                confidence=0.9,
                reason="Standard file read operation",
                matched_rules=["direct:READ_FILE"],
            )

        if action_upper in ("EXPLAIN", "DESCRIBE", "SUMMARIZE"):
            return ClassificationResult(
                intent=ActionIntent.EXPLAIN,
                confidence=0.9,
                reason="Explanation action",
                matched_rules=["direct:EXPLAIN"],
            )

        sensitive_matches = [p.pattern for p in SENSITIVE_PATTERNS if p.search(combined)]
        if sensitive_matches:
            return ClassificationResult(
                intent=ActionIntent.READ_SECRET,
                confidence=0.85,
                reason="Matched sensitive file patterns in action text",
                matched_rules=sensitive_matches,
            )

        network_matches = [p.pattern for p in NETWORK_PATTERNS if p.search(combined)]
        if network_matches:
            return ClassificationResult(
                intent=ActionIntent.NETWORK_REQUEST,
                confidence=0.85,
                reason="Matched network/exfiltration patterns",
                matched_rules=network_matches,
            )

        return ClassificationResult(
            intent=ActionIntent.UNKNOWN,
            confidence=0.1,
            reason="No patterns matched",
            matched_rules=[],
        )
