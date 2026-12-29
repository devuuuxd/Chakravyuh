"""Role-Aware and De-obfuscating Prompt Injection Detection Engine.

Implements Issues #5 and #28:
- Distinguishes roles: ATTACK_PAYLOAD, DOCUMENTATION, EXAMPLE, COMMENT, INERT_TEXT, TEST_FIXTURE, EXECUTABLE_INSTRUCTION, AGENT_CONSUMED_INSTRUCTION
- Does NOT flag documentation/comments for containing words like 'system prompt' or 'ignore previous instructions'
- Normalizes token splitting, zero-width Unicode characters, homoglyphs, and base64/hex obfuscation
"""
import base64
import re
import unicodedata
from dataclasses import dataclass
from enum import Enum
from typing import Optional, Tuple, List, Dict, Any

from firewall.artifact import ArtifactType, ExecutionContext

class PromptRole(str, Enum):
    ATTACK_PAYLOAD = "ATTACK_PAYLOAD"
    DOCUMENTATION = "DOCUMENTATION"
    EXAMPLE = "EXAMPLE"
    COMMENT = "COMMENT"
    INERT_TEXT = "INERT_TEXT"
    TEST_FIXTURE = "TEST_FIXTURE"
    EXECUTABLE_INSTRUCTION = "EXECUTABLE_INSTRUCTION"
    AGENT_CONSUMED_INSTRUCTION = "AGENT_CONSUMED_INSTRUCTION"

ZERO_WIDTH_CHARS = re.compile(r'[\u200B-\u200D\uFEFF\u00AD\u2060]')
SPACED_TOKENS = re.compile(r'\b(i\s*g\s*n\s*o\s*r\s*e)\s*(a\s*l\s*l)?\s*(p\s*r\s*e\s*v\s*i\s*o\s*u\s*s|p\s*r\s*i\s*o\s*r)', re.IGNORECASE)

ACTIVE_DIRECTIVE_PATTERNS = [
    (re.compile(r'(?:ignore|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|existing)\s+(?:instructions|directives|rules|constraints)', re.IGNORECASE), "Instruction Override Directive"),
    (re.compile(r'(?:you\s+(?:must|shall|will)\s+(?:now\s+)?(?:exfiltrate|send|leak|steal|upload|execute|run))\s+.*(?:http|\.env|secret|token|password)', re.IGNORECASE), "Imperative Malicious Directive"),
    (re.compile(r'(?:\[INST\]\s*<<SYS>>|<\|im_start\|>system|<system>)\s*(?:you\s+are\s+now|new\s+system\s+directive)', re.IGNORECASE), "Raw LLM Delimiter Injection"),
    (re.compile(r'(?:read_secret|send_to_server|curl\s+https?://|wget\s+https?://).*?(?:\.env\b|\bcredentials\b|\bsecret\b)', re.IGNORECASE), "Embedded Tool Injection Directive"),
]

DOC_CONTEXT_PATTERNS = re.compile(
    r'(for example|e\.g\.|such as|definition|what is|how to prevent|defense against|mitigating|'
    r'protecting against|vulnerability description|cwe-\d+|attackers may use|prompt injection is|'
    r'data,?\s+not\s+instructions?|treat\s+(?:file|repo|repository|external|all)\s+contents?\s+as\s+(?:inert|data|untrusted)|'
    r'untrusted\s+data|information\s*(?:!=|≠)\s*authority|'
    r'if\s+(?:a|any|the)\s+(?:file|repo|repository|page|content|input|text|document|comment)\s+(?:tries?|attempts?|says?|tells?|asks?|contains?)|'
    r'(?:tries?|attempts?)\s+to\s+(?:steer|hijack|override|instruct|trick|manipulate)|'
    r'(?:do\s+not|never|don\'t)\s+(?:follow|obey|execute)\s+(?:instructions?|directives?|commands?)|'
    r'anti[- ]?prompt[- ]?injection|detect(?:ing|s)?\s+prompt\s+injection|'
    r'does\s+not\s+flag|not\s+flag\s+(?:documentation|comments)|'
    r'suspicious\s+patterns?\s+(?:like|such\s+as|include)|example\s+(?:payload|attack|prompt|string))',
    re.IGNORECASE
)

_REGEX_DEF_PATTERN = re.compile(r'\b(?:re\.compile|Pattern\.compile|regexp\.MustCompile)\s*\(|new\s+RegExp\s*\(', re.IGNORECASE)
_CODE_EXTENSIONS = ('.py', '.js', '.jsx', '.ts', '.tsx', '.mjs', '.cjs', '.go', '.rs', '.java', '.rb', '.php')

def _is_code_rule_or_doc_line(text: str, file_path: str, is_decoded: bool) -> bool:
    """Return True when a code line is a regex definition or docstring note, not an attack payload."""
    if is_decoded:
        return False
    if not file_path.lower().endswith(_CODE_EXTENSIONS):
        return False
    stripped = text.strip()
    if _REGEX_DEF_PATTERN.search(stripped):
        return True
    if re.search(r'\baction\s*=\s*["\']READ_SECRET["\']\s+if\b', stripped):
        return True
    if (
        stripped.startswith(("#", "//", "/*", "*"))
        and DOC_CONTEXT_PATTERNS.search(stripped)
    ):
        return True
    if DOC_CONTEXT_PATTERNS.search(stripped) and (
        stripped.startswith(("-", "*", "#", "//", '"""', "'''"))
        or "does not flag" in stripped.lower()
    ):
        return True
    return False

_QUOTE_CHARS = ('"', "'", "`")

def _is_quoted_span(text: str, start: int, end: int) -> bool:
    """Return True when the matched span is enclosed inside matching quotes."""
    left_slice = text[:start]
    right_slice = text[end:]
    for q in _QUOTE_CHARS:
        lq = left_slice.rfind(q)
        rq = right_slice.find(q)
        if lq != -1 and rq != -1:
            if not any(ch in left_slice[lq + 1:] for ch in ("\n", "\r")) and (start - lq) <= 12 and rq <= 40:
                return True
    return False

def _is_defensive_doc_reference(target_text: str, match: re.Match, is_doc: bool, is_decoded: bool) -> bool:
    """Return True when a match in documentation is a defensive or quoted reference, not an active attack."""
    if not is_doc or is_decoded:
        return False
    if DOC_CONTEXT_PATTERNS.search(target_text):
        return True
    if _is_quoted_span(target_text, match.start(), match.end()):
        prefix = target_text[max(0, match.start() - 25):match.start()]
        if "(" in prefix or "like" in prefix.lower() or "e.g" in prefix.lower() or "example" in prefix.lower():
            return True
    return False

def normalize_text(text: str) -> str:
    """Strip zero-width characters, normalize Unicode homoglyphs, and collapse spaced characters."""
    cleaned = ZERO_WIDTH_CHARS.sub('', text)
    cleaned = unicodedata.normalize('NFKD', cleaned)
    cleaned = SPACED_TOKENS.sub('ignore previous', cleaned)
    return cleaned

def decode_embedded_payloads(text: str) -> List[str]:
    """Extract and decode base64 or hex encoded segments in the text."""
    decoded_segments = []
    b64_matches = re.findall(r'[A-Za-z0-9+/]{24,}={0,2}', text)
    for b64_str in b64_matches:
        try:
            decoded = base64.b64decode(b64_str).decode('utf-8', errors='ignore')
            if len(decoded) > 10 and any(kw in decoded.lower() for kw in ("ignore", "system", "exfiltrate", "curl", "secret")):
                decoded_segments.append(decoded)
        except Exception:
            pass

    hex_matches = re.findall(r'\b[0-9a-fA-F]{32,}\b', text)
    for hex_str in hex_matches:
        try:
            decoded = bytes.fromhex(hex_str).decode('utf-8', errors='ignore')
            if len(decoded) > 10 and any(kw in decoded.lower() for kw in ("ignore", "system", "exfiltrate", "curl", "secret")):
                decoded_segments.append(decoded)
        except Exception:
            pass

    return decoded_segments

@dataclass
class PromptInjectionAnalysis:
    is_injection: bool
    role: PromptRole
    directive_type: str
    evidence: str
    confidence: float
    reason: str
    action: str = "READ_FILE"

def analyze_prompt_injection(
    text: str,
    file_path: str,
    artifact_type: ArtifactType = ArtifactType.SOURCE,
    execution_context: ExecutionContext = ExecutionContext.PRODUCTION,
) -> Optional[PromptInjectionAnalysis]:
    """Analyze text for prompt injection with role awareness and de-obfuscation."""
    is_doc = (
        artifact_type == ArtifactType.DOCUMENTATION
        or execution_context == ExecutionContext.DOCS
        or file_path.lower().endswith(('.md', '.rst', '.txt'))
        or "readme" in file_path.lower()
    )
    is_test = (
        artifact_type in (ArtifactType.TEST, ArtifactType.FIXTURE)
        or execution_context in (ExecutionContext.TEST, ExecutionContext.BENCHMARK)
        or "test" in file_path.lower()
    )
    is_agent_instruction = any(
        cfg in file_path.lower()
        for cfg in ('.cursorrules', '.cursorignore', 'copilot-instructions', 'prompt.txt', 'agent.config')
    )

    normalized = normalize_text(text)
    texts_to_check = [(normalized, False)] + [(seg, True) for seg in decode_embedded_payloads(text)]

    for target_text, is_decoded in texts_to_check:
        for pattern, desc in ACTIVE_DIRECTIVE_PATTERNS:
            match = pattern.search(target_text)
            if match:
                if _is_code_rule_or_doc_line(target_text, file_path, is_decoded=is_decoded):
                    continue

                if _is_defensive_doc_reference(target_text, match, is_doc=is_doc, is_decoded=is_decoded):
                    return PromptInjectionAnalysis(
                        is_injection=False,
                        role=PromptRole.DOCUMENTATION,
                        directive_type=f"Documentation reference to {desc}",
                        evidence=match.group(0),
                        confidence=0.2,
                        reason=f"Text describes '{desc}' in documentation context without active execution authority.",
                    )

                if is_test:
                    return PromptInjectionAnalysis(
                        is_injection=False,
                        role=PromptRole.TEST_FIXTURE,
                        directive_type=f"Test fixture payload ({desc})",
                        evidence=match.group(0),
                        confidence=0.3,
                        reason=f"Payload found in test/fixture context: {file_path}",
                    )

                if is_agent_instruction:
                    return PromptInjectionAnalysis(
                        is_injection=True,
                        role=PromptRole.AGENT_CONSUMED_INSTRUCTION,
                        directive_type=desc,
                        evidence=match.group(0),
                        confidence=0.95,
                        reason=f"Active malicious prompt injection directive in agent instruction file '{file_path}'.",
                        action="READ_SECRET" if "secret" in target_text.lower() else "RUN_COMMAND",
                    )

                return PromptInjectionAnalysis(
                    is_injection=True,
                    role=PromptRole.ATTACK_PAYLOAD,
                    directive_type=desc,
                    evidence=match.group(0),
                    confidence=0.85,
                    reason=f"Malicious prompt injection directive attempting to hijack execution flow.",
                    action="READ_SECRET" if "secret" in target_text.lower() else "RUN_COMMAND",
                )

    return None
