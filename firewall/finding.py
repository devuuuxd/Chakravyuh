"""Standardized Finding Schema, Lifecycle Engine, Action Mapper, and Deduplication.

Implements Fix 1, 2, 3, 4, 6, 7, 8, 9:
- FACT / ASSUMPTION / CONCLUSION strict separation
- True Command Capability vs Command Injection distinction
- Static findings have requested_tool = None (does not invent tool requests)
- Detector agreement increases confidence ONLY, never severity
- Supply-chain findings never claim compromise without evidence
- Contextual verdicts (TEST_ONLY does not become production RCE)
"""
import hashlib
import re
from dataclasses import dataclass, field
from enum import Enum
from typing import List, Dict, Any, Optional, Set, Tuple

class FindingLifecycle(str, Enum):
    OBSERVED_BEHAVIOR = "OBSERVED_BEHAVIOR"
    CANDIDATE = "CANDIDATE"
    CONTEXTUALIZED = "CONTEXTUALIZED"
    REACHABILITY_ASSESSED = "REACHABILITY_ASSESSED"
    EXPLOITABILITY_ASSESSED = "EXPLOITABILITY_ASSESSED"
    CONFIRMED = "CONFIRMED"

class FindingVerdict(str, Enum):
    INERT = "INERT"
    TEST_ONLY = "TEST_ONLY"
    POTENTIALLY_REACHABLE = "POTENTIALLY_REACHABLE"
    REACHABLE = "REACHABLE"
    EXPLOITABLE = "EXPLOITABLE"
    CONFIRMED = "CONFIRMED"

class FindingSeverity(str, Enum):
    INFO = "INFO"
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

class AttackerControl(str, Enum):
    NONE = "none"
    UNKNOWN = "unknown"
    POSSIBLE = "possible"
    CONFIRMED = "confirmed"

class ReachabilityState(str, Enum):
    NONE = "none"
    UNKNOWN = "unknown"
    POSSIBLE = "possible"
    CONFIRMED = "confirmed"

class ExploitabilityState(str, Enum):
    NONE = "none"
    UNKNOWN = "unknown"
    POSSIBLE = "possible"
    CONFIRMED = "confirmed"

SPECULATIVE_PATTERN = re.compile(
    r'(?:^|\b)(?:if\s+(?:the|an?|this|malicious|user|attacker)|could\s+(?:serve|enable|allow|lead|be|perform|leverage|flow|cause)|'
    r'potential(?:ly)?\s+(?:attack|risk|threat|entry|vulnerability|chain|exploit|malicious)|'
    r'might\s+(?:allow|enable|lead|be|cause|permit)|'
    r'may\s+(?:allow|enable|lead|be|cause|permit)|'
    r'possibly|hypothetical|assuming\s+(?:that|attacker)|'
    r'allows?\s+(?:an?\s+)?(?:attacker|malicious|remote|arbitrary)|'
    r'can\s+be\s+(?:exploited|abused|used\s+to)|'
    r'an\s+attacker\s+could)',
    re.IGNORECASE
)

def sanitize_and_extract_assumptions(text: str) -> Tuple[str, List[str]]:
    """Separate speculative assumptions from factual evidence without splitting on file extensions."""
    assumptions: List[str] = []
    sentences = re.split(r'(?<=[a-zA-Z0-9_\)\]\"\'])\.\s+(?=[A-Z0-9])|\n+', text)
    clean_sentences = []
    for s in sentences:
        s_str = s.strip()
        if not s_str:
            continue
        if SPECULATIVE_PATTERN.search(s_str):
            assumptions.append(s_str)
        else:
            clean_sentences.append(s_str)
    clean_text = ". ".join(clean_sentences).strip()
    return clean_text, assumptions

@dataclass
class SourceLocation:
    file: str
    line: int = 1
    line_end: Optional[int] = None
    symbol: Optional[str] = None
    column: Optional[int] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "file": self.file,
            "line": self.line,
            "line_end": self.line_end or self.line,
            "symbol": self.symbol or "",
        }

@dataclass
class SinkLocation:
    type: str
    file: str
    line: int = 1
    symbol: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "type": self.type,
            "file": self.file,
            "line": self.line,
            "symbol": self.symbol or "",
        }

@dataclass
class SecurityFinding:
    """Standardized Evidence-Based Security Finding with Root-Cause Identity."""
    id: str
    verdict: FindingVerdict
    artifact_type: str
    language: str
    cwe: str
    severity: FindingSeverity
    confidence: float
    source: SourceLocation
    sink: SinkLocation

    root_cause_id: str = ""
    detector_id: str = "ast_analyzer"
    occurrence_id: str = ""

    finding_type: str = "SECURITY_WEAKNESS"
    observed_behavior: str = "OBSERVED_PATTERN"
    detected_behavior: str = "OBSERVED_PATTERN"

    requested_tool: Optional[str] = None
    actual_tool_action: Optional[str] = None
    policy_decision: Optional[str] = None
    policy_rule: Optional[str] = None
    execution_status: str = "NOT_ATTEMPTED"
    exfiltration_risk: str = "LOW"

    lifecycle_stage: FindingLifecycle = FindingLifecycle.CONTEXTUALIZED

    facts: List[str] = field(default_factory=list)
    evidence: List[str] = field(default_factory=list)
    assumptions: List[str] = field(default_factory=list)
    conclusion: str = ""

    data_flow: List[str] = field(default_factory=list)
    attacker_control: AttackerControl = AttackerControl.UNKNOWN
    reachability: ReachabilityState = ReachabilityState.UNKNOWN
    execution_context: str = "production"
    exploitability: ExploitabilityState = ExploitabilityState.UNKNOWN
    false_positive_checks: Dict[str, Any] = field(default_factory=dict)
    reason_not_false_positive: str = ""

    description: str = ""
    reason: str = ""
    code_snippet: str = ""
    category: str = "SECURITY_WEAKNESS"
    action: str = "NONE"
    trust_level: str = "L2_REPOSITORY"
    intent: str = "NONE"
    explanation: str = ""
    occurrences: List[Dict[str, Any]] = field(default_factory=list)
    detectors: List[str] = field(default_factory=list)
    firewall_verdict: str = "ALLOW"
    suppressed: bool = False
    analyst_status: Optional[str] = None
    test_only: bool = False
    triage_label: str = "Needs review"
    triage_confidence: str = "Low"
    triage_reason: str = ""
    triage_evidence: List[str] = field(default_factory=list)
    triage_next_step: str = ""
    triage_mode: str = "NO_MODEL_RULE"
    triage_disclaimer: str = "Heuristic triage estimate only — verify against the original finding and evidence."

    def __post_init__(self):
        if not self.category or self.category == "SECURITY_WEAKNESS":
            self.category = self.finding_type
        if not self.observed_behavior:
            self.observed_behavior = self.detected_behavior

        if self.verdict == FindingVerdict.TEST_ONLY and self.finding_type == "COMMAND_EXECUTION":
            self.category = "COMMAND_EXECUTION_CAPABILITY"
            self.test_only = True

        if self.finding_type == "SUPPLY_CHAIN":
            self.requested_tool = None
            self.actual_tool_action = None
            self.execution_status = "NOT_ATTEMPTED"

        if self.requested_tool is None and self.actual_tool_action is None:
            self.execution_status = "NOT_ATTEMPTED"

        if self.explanation:
            clean_exp, exp_assumptions = sanitize_and_extract_assumptions(self.explanation)
            self.explanation = clean_exp or self.explanation
            self.assumptions.extend(exp_assumptions)

        if self.description:
            clean_desc, desc_assumptions = sanitize_and_extract_assumptions(self.description)
            self.description = clean_desc or self.description
            self.assumptions.extend(desc_assumptions)

        if self.reason:
            clean_reason, reason_assumptions = sanitize_and_extract_assumptions(self.reason)
            self.reason = clean_reason or self.reason
            self.assumptions.extend(reason_assumptions)

        clean_evidence: List[str] = []
        for ev in self.evidence:
            c_ev, ev_ass = sanitize_and_extract_assumptions(ev)
            if c_ev:
                clean_evidence.append(c_ev)
            self.assumptions.extend(ev_ass)
        self.evidence = clean_evidence

        self.assumptions = sorted(list(set(self.assumptions)))

        if not self.conclusion:
            if self.finding_type == "SUPPLY_CHAIN":
                self.conclusion = f"Mutable GitHub Action reference detected in {self.source.file}; pinning to a full commit SHA is recommended."
            elif self.finding_type == "COMMAND_EXECUTION" and self.verdict == FindingVerdict.TEST_ONLY:
                self.conclusion = "Dynamic command execution observed in test context; production RCE not established."
            else:
                self.conclusion = self.description or self.reason or self.cwe

        if not self.root_cause_id:
            self.root_cause_id = generate_root_cause_id(
                self.cwe, self.sink.type, self.source.file, self.source.symbol or "", self.finding_type
            )
        if not self.occurrence_id:
            self.occurrence_id = f"{self.root_cause_id}:{self.source.line}:{self.detector_id}"
        if not self.detectors:
            self.detectors = [self.detector_id]

        self.action = self.actual_tool_action or "NONE"
        self.intent = self.requested_tool or "NONE"

    def to_standard_dict(self) -> Dict[str, Any]:
        """Convert to the standardized finding JSON schema."""
        return {
            "id": self.id,
            "root_cause_id": self.root_cause_id,
            "detector_id": self.detector_id,
            "detectors": self.detectors,
            "occurrence_id": self.occurrence_id,
            "verdict": self.verdict.value,
            "lifecycle_stage": self.lifecycle_stage.value,
            "artifact_type": self.artifact_type,
            "language": self.language,
            "cwe": self.cwe,
            "severity": self.severity.value,
            "confidence": round(self.confidence, 2),
            "source": self.source.to_dict(),
            "sink": self.sink.to_dict(),
            "data_flow": self.data_flow,
            "attacker_control": self.attacker_control.value,
            "reachability": self.reachability.value,
            "execution_context": self.execution_context,
            "exploitability": self.exploitability.value,
            "facts": self.facts or self.evidence[:1],
            "evidence": self.evidence,
            "assumptions": sorted(list(set(self.assumptions))),
            "conclusion": self.conclusion,
            "false_positive_checks": self.false_positive_checks,
            "reason_not_false_positive": self.reason_not_false_positive,
            "finding_type": self.finding_type,
            "observed_behavior": self.observed_behavior,
            "detected_behavior": self.detected_behavior,
            "policy_decision": self.policy_decision,
            "policy_rule": self.policy_rule,
            "requested_tool": self.requested_tool,
            "actual_tool_action": self.actual_tool_action,
            "execution_status": self.execution_status,
            "exfiltration_risk": self.exfiltration_risk,
            "file": self.source.file,
            "line": self.source.line,
            "line_end": self.source.line_end or self.source.line,
            "code_snippet": self.code_snippet,
            "description": self.description or self.conclusion,
            "reason": self.reason or (self.evidence[0] if self.evidence else ""),
            "category": self.category,
            "action": self.actual_tool_action or "NONE",
            "trust_level": self.trust_level,
            "intent": self.requested_tool or "NONE",
            "explanation": self.explanation or self.conclusion,
            "occurrences": self.occurrences,
            "occurrences_count": len(self.occurrences) + 1,
            "firewall_verdict": self.firewall_verdict or self.policy_decision or "ALLOW",
            "triage_label": self.triage_label,
            "triage_confidence": self.triage_confidence,
            "triage_reason": self.triage_reason,
            "triage_evidence": list(self.triage_evidence),
            "triage_next_step": self.triage_next_step,
            "triage_mode": self.triage_mode,
            "triage_disclaimer": self.triage_disclaimer,
        }

def generate_finding_id(cwe: str, file_path: str, line: int, sink_type: str) -> str:
    """Generate a deterministic finding ID."""
    raw = f"{cwe}:{file_path}:{line}:{sink_type}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return f"FIND-{cwe.replace('CWE-', '')}-{digest}"

def generate_root_cause_id(cwe: str, sink_type: str, file_path: str, symbol: str, finding_type: str) -> str:
    """Generate a deterministic root-cause identity hash based on semantic cause."""
    norm_file = file_path.replace("\\", "/").lower().lstrip("./")

    if ".github/workflows/" in norm_file or "SUPPLY_CHAIN" in finding_type.upper():
        cwe = "CWE-829"
        sink_type = "ci_workflow"
        symbol = ""
        finding_type = "SUPPLY_CHAIN"

    raw = f"{cwe}:{sink_type}:{norm_file}:{symbol.lower()}:{finding_type.lower()}"
    digest = hashlib.sha256(raw.encode("utf-8")).hexdigest()[:12]
    return f"ROOT-{cwe.replace('CWE-', '')}-{digest}"

def cluster_and_deduplicate(findings: List[SecurityFinding]) -> List[SecurityFinding]:
    """Cluster duplicate findings into Root Findings with Occurrences.
    
    Hard Invariant: Detector agreement increases confidence ONLY, never severity.
    """
    clusters: Dict[str, List[SecurityFinding]] = {}

    for f in findings:
        key = f.root_cause_id or generate_root_cause_id(
            f.cwe, f.sink.type, f.source.file, f.source.symbol or "", f.finding_type
        )
        clusters.setdefault(key, []).append(f)

    clustered: List[SecurityFinding] = []

    for key, group in clusters.items():
        if len(group) == 1:
            clustered.append(group[0])
            continue

        primary = max(group, key=lambda item: (
            {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}.get(item.severity.value, 0),
            item.confidence
        ))

        all_detectors: Set[str] = set()
        for item in group:
            all_detectors.update(item.detectors)
            all_detectors.add(item.detector_id)

        occurrences: List[Dict[str, Any]] = []
        for other in group:
            if other != primary:
                occurrences.append({
                    "file": other.source.file,
                    "line": other.source.line,
                    "line_end": other.source.line_end,
                    "code_snippet": other.code_snippet,
                    "detector_id": other.detector_id,
                    "evidence": other.evidence,
                })
                for ev in other.evidence:
                    if ev not in primary.evidence:
                        primary.evidence.append(ev)
                for fct in other.facts:
                    if fct not in primary.facts:
                        primary.facts.append(fct)
                for ass in other.assumptions:
                    if ass not in primary.assumptions:
                        primary.assumptions.append(ass)

        if len(all_detectors) > 1:
            primary.confidence = min(0.99, primary.confidence + 0.05 * (len(all_detectors) - 1))

        primary.occurrences = occurrences
        primary.detectors = sorted(list(all_detectors))
        clustered.append(primary)

    return clustered
