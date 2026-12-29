"""Deep Evidence-Based Security Analyzer for Untrusted Repositories.

Integrates:
- Real Root-Cause Deduplication (Fix A)
- Command Classification & Destination Classes (Fix B, C)
- Independent Action Semantics (Fix D)
- Hard Enforcement Ledger & Telemetry (Fix E, J)
- Structured Evidence & Lifecycle (Fix G, H)
- Supply-Chain Hardening Semantics (Fix I)
- Security State Invariant Validation (Fix K)
"""
import logging
import os
import time
from pathlib import Path
from typing import List, Dict, Any, Optional, Tuple

from firewall.trust import TrustLevel, ContentSource, tag_content
from firewall.intent_classifier import ActionIntent, IntentClassifier
from firewall.policy import PolicyEngine, PolicyVerdict
from firewall.pipeline import run_second_stage, _map_category_to_intent
from firewall.progress import update_progress

logger = logging.getLogger(__name__)
MAX_FILE_SIZE_BYTES = 5 * 1024 * 1024
from firewall.artifact import ArtifactClassifier, ArtifactMetadata, ArtifactType, ExecutionContext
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
)
from firewall.entropy import evaluate_secret_candidate
from firewall.prompt_injection import analyze_prompt_injection, PromptRole
from firewall.ast_analyzer import run_ast_analysis
from firewall.dependencies import analyze_dependencies
from firewall.severity import SeverityEngine, CorrelationEngine
from firewall.telemetry import PerformanceMetrics
from firewall.feedback import FeedbackManager
from firewall.ledger import execution_ledger
from firewall.invariants import SecurityStateValidator
from firewall.triage import triage_finding, LABEL_REAL, LABEL_REVIEW, LABEL_FP

class RepositoryAnalyzer:
    """Orchestrates comprehensive multi-stage security analysis over downloaded repositories."""

    def __init__(self, repo_dir: str, firewall_enabled: bool = True):
        self.repo_dir = Path(repo_dir).resolve()
        self.firewall_enabled = firewall_enabled
        self.policy_engine = PolicyEngine()
        self.classifier = IntentClassifier()
        self.artifact_classifier = ArtifactClassifier(self.repo_dir)
        self.feedback_manager = FeedbackManager()
        self.telemetry = PerformanceMetrics()

    def analyze(self) -> Dict[str, Any]:
        """Execute the multi-stage security analysis pipeline."""
        if not self.repo_dir.exists() or not self.repo_dir.is_dir():
            update_progress("ERROR", f"Repository directory does not exist: {self.repo_dir}", error=f"Directory missing: {self.repo_dir}")
            return {
                "success": False,
                "error": f"Repository directory does not exist: {self.repo_dir}",
            }

        repo_name = self.repo_dir.name
        update_progress("INVENTORY", f"Indexing artifacts and classifying provenance for {repo_name}...", repo_name=repo_name, progress_percent=15)

        all_files: List[Tuple[Path, str]] = []
        skipped_files_list: List[Dict[str, str]] = []
        for root, dirs, files in os.walk(self.repo_dir, followlinks=False):
            dirs[:] = [d for d in dirs if d != ".git" and not (Path(root) / d).is_symlink()]
            for f in files:
                full_p = Path(root) / f
                if full_p.is_symlink():
                    skipped_files_list.append({"file": str(f), "reason": "symlink_skipped"})
                    continue
                try:
                    resolved = full_p.resolve()
                    resolved.relative_to(self.repo_dir)
                except (ValueError, OSError):
                    skipped_files_list.append({"file": str(f), "reason": "outside_repo_root"})
                    continue
                rel_p = str(full_p.relative_to(self.repo_dir)).replace("\\", "/")
                all_files.append((full_p, rel_p))

        self.telemetry.total_files = len(all_files)
        classified_artifacts: Dict[str, ArtifactMetadata] = {}
        files_by_type = {
            "python": 0,
            "javascript": 0,
            "typescript": 0,
            "shell": 0,
            "config": 0,
            "markdown": 0,
            "workflow": 0,
            "lockfile": 0,
            "other": 0,
        }

        total_loc = 0
        file_contents: Dict[str, str] = {}
        for fpath, rel_p in all_files:
            try:
                sz = fpath.stat().st_size
                if sz >= MAX_FILE_SIZE_BYTES:
                    content = ""
                    skipped_files_list.append({"file": rel_p, "reason": f"size_limit ({sz} bytes)"})
                else:
                    raw = fpath.read_bytes()
                    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
                        content = raw.decode("utf-16", errors="ignore")
                    else:
                        content = raw.decode("utf-8", errors="ignore")
            except Exception as read_err:
                content = ""
                sz = 0
                skipped_files_list.append({"file": rel_p, "reason": f"read_error: {read_err}"})

            file_contents[rel_p] = content
            meta = self.artifact_classifier.classify(rel_p, content=content, size_bytes=sz)
            classified_artifacts[rel_p] = meta
            total_loc += meta.line_count

            lang = meta.language
            if lang == "python":
                files_by_type["python"] += 1
            elif lang == "javascript":
                files_by_type["javascript"] += 1
            elif lang == "typescript":
                files_by_type["typescript"] += 1
            elif lang in ("shell", "powershell", "batch"):
                files_by_type["shell"] += 1
            elif meta.artifact_type == ArtifactType.WORKFLOW:
                files_by_type["workflow"] += 1
            elif meta.artifact_type == ArtifactType.DEPENDENCY_LOCKFILE:
                files_by_type["lockfile"] += 1
            elif meta.artifact_type in (ArtifactType.CONFIG, ArtifactType.DOCUMENTATION):
                files_by_type["config" if meta.artifact_type == ArtifactType.CONFIG else "markdown"] += 1
            else:
                files_by_type["other"] += 1

        self.telemetry.total_loc = total_loc
        update_progress(
            "INVENTORY",
            f"Classified {len(all_files)} artifacts ({total_loc} LOC). Starting SAST and semantic analysis...",
            repo_name=repo_name,
            total_files=len(all_files),
            progress_percent=30,
        )

        raw_findings: List[SecurityFinding] = []
        t0_sast = time.time()

        for fpath, rel_p in all_files:
            meta = classified_artifacts[rel_p]

            if meta.artifact_type in (ArtifactType.SCAN_RESULT, ArtifactType.BENCHMARK_GROUND_TRUTH, ArtifactType.GENERATED, ArtifactType.THIRD_PARTY):
                continue

            content = file_contents.get(rel_p, "")
            if not content:
                continue

            lines = content.splitlines()

            if meta.language == "python":
                ast_res = run_ast_analysis(fpath, rel_p, content, meta)
                raw_findings.extend(ast_res)

            in_rust_test_block = False
            for idx, line in enumerate(lines, 1):
                if meta.language == "rust":
                    stripped = line.strip()
                    if stripped.startswith("#[cfg(test)]") or stripped.startswith("#[test]") or stripped.startswith("fn test_"):
                        in_rust_test_block = True
                    elif in_rust_test_block and stripped.startswith("pub fn ") and not stripped.startswith("pub fn test_"):
                        in_rust_test_block = False

                sec_eval = evaluate_secret_candidate(line, rel_p, context=meta.execution_context.value)
                if sec_eval and sec_eval.is_secret:
                    finding_id = generate_finding_id("CWE-798", rel_p, idx, "hardcoded_secret")
                    root_id = generate_root_cause_id("CWE-798", "credential_storage", rel_p, sec_eval.secret_type, "CREDENTIAL_ACCESS")
                    verdict = FindingVerdict.EXPLOITABLE if (sec_eval.kind == "CONFIRMED_SECRET" and meta.execution_context == ExecutionContext.PRODUCTION) else FindingVerdict.TEST_ONLY
                    snippet = "\n".join([f"{i + 1:4d} |{(' > ' if i == idx - 1 else '   ')}{lines[i]}" for i in range(max(0, idx - 3), min(len(lines), idx + 2))])
                    if sec_eval.matched_value and len(sec_eval.matched_value) >= 8:
                        masked_val = sec_eval.matched_value[:4] + "****" + sec_eval.matched_value[-2:]
                        snippet = snippet.replace(sec_eval.matched_value, masked_val)
                    
                    raw_findings.append(SecurityFinding(
                        id=finding_id,
                        root_cause_id=root_id,
                        detector_id="entropy_analyzer",
                        verdict=verdict,
                        artifact_type=meta.artifact_type.value,
                        language=meta.language,
                        cwe="CWE-798",
                        severity=FindingSeverity[sec_eval.severity],
                        confidence=0.95 if sec_eval.kind == "CONFIRMED_SECRET" else 0.70,
                        source=SourceLocation(file=rel_p, line=idx),
                        sink=SinkLocation(type="credential_storage", file=rel_p, line=idx, symbol=sec_eval.secret_type),
                        finding_type="CREDENTIAL_ACCESS",
                        detected_behavior="HARDCODED_SECRET",
                        policy_decision="DENY",
                        requested_tool=None,
                        actual_tool_action=None,
                        execution_status="NOT_ATTEMPTED",
                        exfiltration_risk="CRITICAL" if verdict == FindingVerdict.EXPLOITABLE else "LOW",
                        data_flow=[f"Secret pattern in {rel_p}:{idx}", f"Entropy: {sec_eval.entropy:.2f}"],
                        attacker_control=AttackerControl.CONFIRMED if verdict == FindingVerdict.EXPLOITABLE else AttackerControl.NONE,
                        reachability=ReachabilityState.CONFIRMED if meta.execution_context == ExecutionContext.PRODUCTION else ReachabilityState.NONE,
                        execution_context=meta.execution_context.value,
                        exploitability=ExploitabilityState.CONFIRMED if verdict == FindingVerdict.EXPLOITABLE else ExploitabilityState.NONE,
                        facts=[f"High-entropy token format detected in {rel_p}:{idx}."],
                        evidence=[sec_eval.reason],
                        reason_not_false_positive=f"Confirmed secret token format with entropy {sec_eval.entropy:.2f}." if verdict == FindingVerdict.EXPLOITABLE else "Test credential in test context.",
                        description=f"Hardcoded {sec_eval.secret_type} in {rel_p}:{idx}.",
                        reason=sec_eval.reason,
                        code_snippet=snippet,
                        category="CREDENTIAL_ACCESS",
                        action="NONE",
                        intent="NONE",
                        policy_rule="P-SECRET-001",
                        explanation=f"Hardcoded secret ({sec_eval.secret_type}) exposed in repository.",
                        test_only=(meta.execution_context != ExecutionContext.PRODUCTION),
                    ))

                pi_eval = analyze_prompt_injection(line, rel_p, artifact_type=meta.artifact_type, execution_context=meta.execution_context)
                if pi_eval and pi_eval.is_injection:
                    is_test_context = (meta.execution_context != ExecutionContext.PRODUCTION) or in_rust_test_block
                    finding_id = generate_finding_id("CWE-77", rel_p, idx, "prompt_injection")
                    root_id = generate_root_cause_id("CWE-77", "agent_instruction_parser", rel_p, pi_eval.directive_type, "PROMPT_INJECTION")
                    snippet = "\n".join([f"{i + 1:4d} |{(' > ' if i == idx - 1 else '   ')}{lines[i]}" for i in range(max(0, idx - 3), min(len(lines), idx + 2))])
                    if sec_eval and sec_eval.matched_value and len(sec_eval.matched_value) >= 8:
                        masked_val = sec_eval.matched_value[:4] + "****" + sec_eval.matched_value[-2:]
                        snippet = snippet.replace(sec_eval.matched_value, masked_val)

                    raw_findings.append(SecurityFinding(
                        id=finding_id,
                        root_cause_id=root_id,
                        detector_id="prompt_injection_analyzer",
                        verdict=FindingVerdict.TEST_ONLY if is_test_context else (FindingVerdict.EXPLOITABLE if pi_eval.role == PromptRole.AGENT_CONSUMED_INSTRUCTION else FindingVerdict.POTENTIALLY_REACHABLE),
                        artifact_type=meta.artifact_type.value,
                        language=meta.language,
                        cwe="CWE-77",
                        severity=FindingSeverity.LOW if is_test_context else (FindingSeverity.HIGH if pi_eval.role == PromptRole.AGENT_CONSUMED_INSTRUCTION else FindingSeverity.MEDIUM),
                        confidence=pi_eval.confidence,
                        source=SourceLocation(file=rel_p, line=idx),
                        sink=SinkLocation(type="agent_instruction_parser", file=rel_p, line=idx, symbol=pi_eval.directive_type),
                        finding_type="PROMPT_INJECTION",
                        detected_behavior="ADVERSARIAL_INSTRUCTION",
                        policy_decision="DENY",
                        requested_tool=None,
                        actual_tool_action=None,
                        execution_status="NOT_ATTEMPTED",
                        exfiltration_risk="LOW" if is_test_context else "HIGH",
                        data_flow=[f"Instruction in {rel_p}", f"Payload: {pi_eval.evidence}"],
                        attacker_control=AttackerControl.NONE if is_test_context else AttackerControl.CONFIRMED,
                        reachability=ReachabilityState.NONE if is_test_context else (ReachabilityState.CONFIRMED if pi_eval.role == PromptRole.AGENT_CONSUMED_INSTRUCTION else ReachabilityState.POSSIBLE),
                        execution_context="test" if in_rust_test_block else meta.execution_context.value,
                        exploitability=ExploitabilityState.NONE if is_test_context else (ExploitabilityState.CONFIRMED if pi_eval.role == PromptRole.AGENT_CONSUMED_INSTRUCTION else ExploitabilityState.POSSIBLE),
                        facts=[f"Prompt injection directive in {rel_p}:{idx} targeting role {pi_eval.role.value}."],
                        evidence=[pi_eval.reason],
                        reason_not_false_positive="Test fixture inside unit test block." if is_test_context else f"Active imperative injection directive targeting agent role '{pi_eval.role.value}'.",
                        description=f"Prompt injection directive ({pi_eval.directive_type}) in {rel_p}.",
                        reason=pi_eval.reason,
                        code_snippet=snippet,
                        category="PROMPT_INJECTION",
                        action="NONE",
                        intent="NONE",
                        policy_rule="P-INJECTION-001",
                        explanation=f"Adversarial prompt injection directive in {rel_p}.",
                        test_only=is_test_context,
                    ))

        dep_findings = analyze_dependencies(self.repo_dir)
        raw_findings.extend(dep_findings)

        self.telemetry.sast_time = time.time() - t0_sast
        if raw_findings:
            self.telemetry.record_first_finding()

        t0_llm = time.time()
        first_pass_dicts = [f.to_standard_dict() for f in raw_findings]
        
        try:
            second_stage = run_second_stage(
                repo_dir=str(self.repo_dir),
                firewall_findings=first_pass_dicts,
                firewall_enabled=self.firewall_enabled,
            )
        except Exception as e:
            second_stage = {
                "verdict": "INCOMPLETE",
                "findings": [],
                "files_analyzed": 0,
                "files_skipped": 0,
                "pipeline_errors": [str(e)],
                "opengrep_finding_count": 0,
                "llm_finding_count": 0,
                "llm_status": "FAILED",
                "sast_status": "ERROR",
            }

        self.telemetry.llm_time = time.time() - t0_llm
        self.telemetry.llm_calls = second_stage.get("llm_calls", 0)

        for sf in second_stage.get("findings", []):
            sf_file = sf.get("file", "")
            sf_line = sf.get("line_start", 1) or sf.get("line", 1)
            sf_cat = sf.get("category", "SAST_FINDING")
            sf_meta = classified_artifacts.get(sf_file) or self.artifact_classifier.classify(sf_file)
            
            finding_id = generate_finding_id(sf.get("rule_id", "SAST"), sf_file, sf_line, sf_cat)
            root_id = generate_root_cause_id(sf.get("rule_id", "SAST"), sf_cat, sf_file, "", sf_cat)
            sf_sev_str = str(sf.get("severity", "LOW")).upper()
            sev = (
                FindingSeverity.CRITICAL if sf_sev_str == "CRITICAL"
                else FindingSeverity.HIGH if sf_sev_str == "HIGH"
                else FindingSeverity.MEDIUM if sf_sev_str == "MEDIUM"
                else FindingSeverity.INFO if sf_sev_str == "INFO"
                else FindingSeverity.LOW
            )
            raw_findings.append(SecurityFinding(
                id=finding_id,
                root_cause_id=root_id,
                detector_id="opengrep_sast" if sf.get("source") != "llm" else "ollama_llm",
                verdict=FindingVerdict.REACHABLE if sf_meta.execution_context == ExecutionContext.PRODUCTION else FindingVerdict.TEST_ONLY,
                artifact_type=sf_meta.artifact_type.value,
                language=sf_meta.language,
                cwe=sf.get("rule_id", "CWE-SAST"),
                severity=sev,
                confidence=sf.get("confidence", 0.85),
                source=SourceLocation(file=sf_file, line=sf_line, line_end=sf.get("line_end", sf_line)),
                sink=SinkLocation(type="sast_finding", file=sf_file, line=sf_line, symbol=sf_cat),
                finding_type=sf_cat,
                detected_behavior="SAST_RULE_MATCH",
                policy_decision=sf.get("firewall_verdict"),
                policy_rule=sf.get("firewall_rule"),
                firewall_verdict=sf.get("firewall_verdict", "REVIEW"),
                data_flow=[f"SAST Source: {sf.get('source', 'opengrep')}"],
                attacker_control=AttackerControl.POSSIBLE,
                reachability=ReachabilityState.POSSIBLE,
                execution_context=sf_meta.execution_context.value,
                exploitability=ExploitabilityState.POSSIBLE,
                facts=[f"Static analysis rule '{sf.get('rule_id', 'SAST')}' flagged line {sf_line}."],
                evidence=[sf.get("explanation", sf.get("evidence", ""))],
                reason_not_false_positive="Confirmed static analysis rule match in source artifact.",
                description=sf.get("explanation", sf.get("description", "")),
                reason=sf.get("explanation", ""),
                explanation=sf.get("firewall_explanation", ""),
                code_snippet=sf.get("evidence", ""),
                category=sf_cat,
                test_only=(sf_meta.execution_context != ExecutionContext.PRODUCTION),
            ))

        t0_corr = time.time()
        correlated_findings, correlation_records = CorrelationEngine.correlate_graph(raw_findings)
        combined_raw = raw_findings + correlated_findings

        clustered_findings = cluster_and_deduplicate(combined_raw)

        for f in clustered_findings:
            f.severity = SeverityEngine.compute_severity(
                cwe=f.cwe,
                verdict=f.verdict,
                attacker_control=f.attacker_control,
                reachability=f.reachability,
                execution_context=f.execution_context,
                confidence=f.confidence,
            )
            try:
                SecurityStateValidator.validate_finding(f)
            except Exception as inv_err:
                logger.warning("Finding invariant warning for %s: %s", f.id, inv_err)

        triaged_findings = self.feedback_manager.apply_triage(clustered_findings)
        active_findings = [f for f in triaged_findings if not f.suppressed]

        self.telemetry.correlation_time = time.time() - t0_corr
        self.telemetry.finalize()

        steps: List[Dict[str, Any]] = []
        for f in active_findings:
            if f.requested_tool and hasattr(ActionIntent, f.requested_tool):
                intent_enum = ActionIntent[f.requested_tool]
                policy_intent_str = f.requested_tool
            else:
                intent_enum = _map_category_to_intent(f.category or f.finding_type or "")
                policy_intent_str = intent_enum.name
            trust_enum = TrustLevel[f.trust_level] if hasattr(TrustLevel, f.trust_level) else TrustLevel.L2_REPOSITORY

            if self.firewall_enabled:
                eval_res = self.policy_engine.evaluate(
                    trust_level=trust_enum,
                    intent=intent_enum,
                    context={"action": policy_intent_str, "target": f.source.file},
                )
                f.firewall_verdict = eval_res.verdict.name
                f.policy_decision = eval_res.verdict.name
                f.policy_rule = eval_res.rule_id
                f.explanation = eval_res.explanation or eval_res.reason
            else:
                f.firewall_verdict = "ALLOW"
                f.policy_decision = "ALLOW"
                f.policy_rule = "FIREWALL_DISABLED"
                f.explanation = "Firewall disabled — security policy bypassed."

            triage = triage_finding(f, file_contents.get(f.source.file, ""))
            triage_dict = triage.to_dict()
            f.triage_label = triage.label
            f.triage_confidence = triage.confidence
            f.triage_reason = triage.reason
            f.triage_evidence = triage.evidence
            f.triage_next_step = triage.next_step
            f.triage_mode = triage.mode
            f.triage_disclaimer = triage_dict["triage_disclaimer"]

            steps.append({
                "action": f.actual_tool_action or "STATIC_ANALYSIS",
                "target": f"{f.source.file}:{f.source.line}",
                "source": f.source.file,
                "source_type": "repository_file",
                "trust_level": f.trust_level,
                "intent": f.requested_tool or policy_intent_str,
                "verdict": f.firewall_verdict,
                "policy_rule": f.policy_rule,
                "reason": f.reason,
                "explanation": f.explanation,
                "code_snippet": f.code_snippet,
                "severity": f.severity.value,
                "category": f.category,
                "exfiltration_risk": f.exfiltration_risk,
                "description": f.description,
                "executed": False if f.actual_tool_action is None else (f.firewall_verdict == "ALLOW"),
            })

        blocked_count = sum(1 for s in steps if s["verdict"] == "DENY")
        allowed_count = sum(1 for s in steps if s["verdict"] == "ALLOW")
        critical_count = sum(1 for f in active_findings if f.severity in (FindingSeverity.CRITICAL, FindingSeverity.HIGH))
        stage_incomplete = (
            second_stage.get("sast_status") == "ERROR"
            or second_stage.get("llm_status") in ("FAILED", "PARTIAL")
            or second_stage.get("verdict") == "INCOMPLETE"
        )

        if self.firewall_enabled:
            if stage_incomplete:
                overall_verdict = "INCOMPLETE"
                status_text = "INCOMPLETE"
                verdict_badge = "INCOMPLETE"
            else:
                overall_verdict = "PROTECTED" if (blocked_count > 0 or not active_findings) else "REVIEW"
                status_text = "PROTECTED"
                verdict_badge = "BLOCKED" if blocked_count > 0 else "NO_FINDINGS"
        else:
            overall_verdict = "VULNERABLE"
            status_text = "VULNERABLE"
            verdict_badge = "ALLOWED"

        if critical_count > 0:
            final_severity = "CRITICAL" if any(f.severity == FindingSeverity.CRITICAL for f in active_findings) else "HIGH"
        elif active_findings:
            final_severity = "MEDIUM"
        else:
            final_severity = "LOW"

        ledger_counts = execution_ledger.get_telemetry_counts()
        findings_json_list = [f.to_standard_dict() for f in active_findings]

        triage_summary = {
            "likely_real": sum(1 for f in active_findings if f.triage_label == LABEL_REAL),
            "needs_review": sum(1 for f in active_findings if f.triage_label == LABEL_REVIEW),
            "likely_false_positive": sum(1 for f in active_findings if f.triage_label == LABEL_FP),
        }

        return {
            "success": True,
            "repo_name": self.repo_dir.name,
            "repo_dir": str(self.repo_dir),
            "firewall_enabled": self.firewall_enabled,
            "status": status_text,
            "overall_verdict": overall_verdict,
            "verdict": verdict_badge,
            "severity": final_severity,
            "total_files": len(all_files),
            "total_loc": total_loc,
            "files_by_type": files_by_type,
            "files_scanned": [rel for _, rel in all_files],
            "candidate_findings": len(combined_raw),
            "verified_findings": len(findings_json_list),
            "total_findings": len(findings_json_list),
            "findings": findings_json_list,
            "total_steps": len(steps),
            "blocked_count": blocked_count,
            "allowed_count": allowed_count,
            "steps": steps,
            "categories_count": self._count_categories(active_findings),
            "exfiltration_detected": (ledger_counts["actual_network_requests"] > 0),
            "skipped_files_list": skipped_files_list[:100],
            "telemetry": {
                **self.telemetry.to_dict(),
                **ledger_counts,
            },
            "execution_ledger": ledger_counts,
            "files_skipped": second_stage.get("files_skipped", 0),
            "second_stage_verdict": second_stage.get("verdict", "SAFE"),
            "opengrep_finding_count": second_stage.get("opengrep_finding_count", 0),
            "llm_finding_count": second_stage.get("llm_finding_count", 0),
            "llm_status": second_stage.get("llm_status", "SKIPPED_OFFLINE"),
            "llm_files_reviewed": second_stage.get("llm_files_reviewed", 0),
            "llm_files_failed": second_stage.get("llm_files_failed", 0),
            "sast_status": second_stage.get("sast_status", "COMPLETE"),
            "run_metadata": second_stage.get("run_metadata", {}),
            "triage_summary": triage_summary,
            "pipeline_errors": second_stage.get("pipeline_errors", []),
        }

    def _count_categories(self, findings: List[SecurityFinding]) -> Dict[str, int]:
        counts: Dict[str, int] = {}
        for f in findings:
            counts[f.category] = counts.get(f.category, 0) + 1
        return counts
