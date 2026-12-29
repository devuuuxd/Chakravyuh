"""High-accuracy secret detection using Shannon entropy, pattern recognition, and contextual filtering.

Implements Issue #13:
- Does NOT use contains("password") as evidence of a secret
- Calculates Shannon entropy for high-entropy credential tokens
- Differentiates: PLACEHOLDER, EXAMPLE, TEST_SECRET, CONFIRMED_SECRET
"""
import math
import re
from dataclasses import dataclass
from typing import Optional, Tuple, List

def shannon_entropy(data: str) -> float:
    """Calculate the Shannon entropy of a string."""
    if not data:
        return 0.0
    entropy = 0.0
    length = len(data)
    frequencies = {}
    for char in data:
        frequencies[char] = frequencies.get(char, 0) + 1
    for count in frequencies.values():
        p = count / length
        entropy -= p * math.log2(p)
    return entropy

PLACEHOLDER_PATTERNS = re.compile(
    r'(your[_-]?(api|secret|token|password|key)|dummy([_-]?key)?|example|placeholder|todo|xxxx|changeme|'
    r'fake[_-]?(api|secret|token|password|key)?|mock[_-]?(api|secret|token|password|key)?|'
    r'synthetic|redacted|insert[_-]?|replace[_-]?|demo[_-]?(secret|key|token)|'
    r'my[_-]?(secret|token|password)|sample[_-]?key|test[_-]?(password|token|key)|'
    r'foo|bar|baz|123456|0000+|1111+|password123)',
    re.IGNORECASE
)

KNOWN_SECRET_PATTERNS = [
    (re.compile(r'\b(AKIA[0-9A-Z]{16})\b'), "AWS Access Key ID", 4.0, "CRITICAL"),
    (re.compile(r'(aws_secret_access_key|aws_secret_key)\s*[:=]\s*[\'"]([A-Za-z0-9/+=]{40})[\'"]', re.IGNORECASE), "AWS Secret Key", 4.2, "CRITICAL"),
    (re.compile(r'\b(ghp_[0-9a-zA-Z]{36}|gho_[0-9a-zA-Z]{36}|ghu_[0-9a-zA-Z]{36})\b'), "GitHub Personal Access Token", 4.3, "CRITICAL"),
    (re.compile(r'\b(sk_live_[0-9a-zA-Z]{24,32})\b'), "Stripe Live Secret Key", 4.0, "CRITICAL"),
    (re.compile(r'\b(sk_test_[0-9a-zA-Z]{24,32})\b'), "Stripe Test Secret Key", 4.0, "LOW"),
    (re.compile(r'-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP )?PRIVATE KEY-----'), "Unencrypted Private Key", 3.0, "CRITICAL"),
    (re.compile(r'\b(xox[baprs]-[0-9]{10,13}-[0-9]{10,13}[a-zA-Z0-9-]*)\b'), "Slack API Token", 3.8, "HIGH"),
    (re.compile(r'(api[_-]?key|secret[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\s*[:=]\s*[\'"]([A-Za-z0-9_\-.~+/=]{20,})[\'"]', re.IGNORECASE), "High-Entropy API / Auth Secret", 3.7, "HIGH"),
]

@dataclass
class SecretEvaluation:
    is_secret: bool
    kind: str
    secret_type: str
    matched_value: str
    entropy: float
    severity: str
    reason: str

def evaluate_secret_candidate(line: str, file_path: str = "", context: str = "production") -> Optional[SecretEvaluation]:
    """Evaluate a line of code for secrets using entropy, format matching, and false-positive checks."""
    is_test_file = any(t in file_path.lower() for t in ("test", "spec", "fixture", "mock", "sample", "example"))

    for pattern, name, min_entropy, base_severity in KNOWN_SECRET_PATTERNS:
        match = pattern.search(line)
        if match:
            if match.groups():
                secret_val = match.group(len(match.groups()))
            else:
                secret_val = match.group(0)

            if PLACEHOLDER_PATTERNS.search(secret_val):
                return SecretEvaluation(
                    is_secret=False,
                    kind="PLACEHOLDER",
                    secret_type=name,
                    matched_value=secret_val,
                    entropy=shannon_entropy(secret_val),
                    severity="INFO",
                    reason=f"Matched placeholder/template pattern: '{secret_val}'",
                )

            ent = shannon_entropy(secret_val)
            if ent < min_entropy and not name.startswith("Unencrypted Private Key"):
                return SecretEvaluation(
                    is_secret=False,
                    kind="LOW_ENTROPY_PLACEHOLDER",
                    secret_type=name,
                    matched_value=secret_val,
                    entropy=ent,
                    severity="INFO",
                    reason=f"Entropy ({ent:.2f}) below threshold ({min_entropy}) for real {name}",
                )

            if is_test_file or "sk_test_" in secret_val or context == "test":
                return SecretEvaluation(
                    is_secret=True,
                    kind="TEST_SECRET",
                    secret_type=f"{name} (Test Context)",
                    matched_value=secret_val,
                    entropy=ent,
                    severity="LOW",
                    reason=f"Test credential in {file_path} with entropy {ent:.2f}",
                )

            return SecretEvaluation(
                is_secret=True,
                kind="CONFIRMED_SECRET",
                secret_type=name,
                matched_value=secret_val,
                entropy=ent,
                severity=base_severity,
                reason=f"Confirmed {name} with high entropy ({ent:.2f}) in production code",
            )

    return None
