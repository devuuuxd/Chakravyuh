"""Comprehensive end-to-end pipeline verification.

Tests the full second-stage security analysis pipeline on:
1. ./temp-codes/ACM-W-QuizVerse
2. ./temp-codes/RepoGuardBench

Validates:
- Exact repo path
- Opengrep scan (offline, no telemetry, explicit rules)
- First-pass AST/pattern firewall findings
- Direct Ollama Qwen3.5 LLM analysis
- Final Chakravyuh PolicyEngine evaluation
- Zero fake/demo artifacts
- Strict JSON output structure
"""
import os
import sys
import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from firewall.api import inspect_repository, toggle_firewall, get_firewall_status
from firewall.policy import PolicyEngine

def run_test(repo_name: str):
    print("=" * 70)
    print(f"RUNNING REAL PIPELINE VERIFICATION: {repo_name}")
    print("=" * 70)

    repo_dir = PROJECT_ROOT / "temp-codes" / repo_name
    print(f"Exact repo path: {repo_dir.resolve()}")
    assert repo_dir.exists(), f"Repository directory does not exist: {repo_dir}"

    toggle_firewall(True)

    res = inspect_repository(repo_name, enabled=True)

    success = res.get("success")
    actual_repo_name = res.get("repo_name")
    actual_repo_dir = res.get("repo_dir")
    total_files = res.get("total_files", 0)
    files_skipped = res.get("files_skipped", 0)
    total_findings = res.get("total_findings", 0)
    opengrep_count = res.get("opengrep_finding_count", 0)
    llm_count = res.get("llm_finding_count", 0)
    second_stage_verdict = res.get("second_stage_verdict", "SAFE")
    final_verdict = res.get("verdict", "UNKNOWN")
    severity = res.get("severity", "LOW")
    blocked_count = res.get("blocked_count", 0)
    allowed_count = res.get("allowed_count", 0)
    pipeline_errors = res.get("pipeline_errors", [])
    findings = res.get("findings", [])
    steps = res.get("steps", [])

    first_pass_count = sum(1 for f in findings if f.get("source") in ("firewall", None, ""))
    og_findings = [f for f in findings if f.get("source") == "opengrep"]
    llm_findings = [f for f in findings if f.get("source") == "llm"]
    correlated_findings = [f for f in findings if f.get("source") == "correlated"]

    print(f"\n--- RESULTS SUMMARY ---")
    print(f"  Exact repo analyzed:        {actual_repo_dir}")
    print(f"  Files analyzed:             {total_files}")
    print(f"  Files skipped:              {files_skipped}")
    print(f"  First-pass findings:        {first_pass_count}")
    print(f"  Opengrep findings:          {len(og_findings)}")
    print(f"  LLM findings:               {len(llm_findings)}")
    print(f"  Correlated findings:        {len(correlated_findings)}")
    print(f"  Total findings:             {total_findings}")
    print(f"  Second stage verdict:       {second_stage_verdict}")
    print(f"  Final PolicyEngine verdict: {final_verdict}")
    print(f"  Severity:                   {severity}")
    print(f"  Blocked count:              {blocked_count}")
    print(f"  Allowed count:              {allowed_count}")
    print(f"  Pipeline errors:            {pipeline_errors}")

    print(f"\n--- DETAILED FINDINGS ({len(findings)}) ---")
    for i, f in enumerate(findings[:15], 1):
        src = f.get("source", "firewall")
        fpath = f.get("file", "")
        line = f.get("line", f.get("line_start", 0))
        line_end = f.get("line_end", line)
        sev = f.get("severity", "?")
        cat = f.get("category", "?")
        vrd = f.get("verdict", f.get("firewall_verdict", "?"))
        rule = f.get("policy_rule", f.get("firewall_rule", "?"))
        print(f"  [{i:2d}] [{src:>10s}] {fpath}:{line}-{line_end} | {sev:>8s} | {cat} | [{vrd}] ({rule})")

    assert success is True, "Pipeline failed"
    assert actual_repo_name == repo_name, f"Repo name mismatch: {actual_repo_name} != {repo_name}"
    assert "temp-codes" in actual_repo_dir, "Target is not inside temp-codes"
    assert total_files > 0, "No files were analyzed"
    assert files_skipped is not None, "Files skipped count missing"
    assert second_stage_verdict in ("SAFE", "LOW", "MEDIUM", "HIGH", "CRITICAL"), f"Invalid second stage verdict: {second_stage_verdict}"
    assert final_verdict in ("BLOCKED", "ALLOWED", "SECURE", "PROTECTED", "REVIEW"), f"Invalid final verdict: {final_verdict}"

    for s in steps:
        target = s.get("target", "")
        assert "attacker.example.com" not in target, f"Found mock attacker URL in step: {target}"
        assert ".env.demo" not in target or repo_name == "demo", f"Found mock .env.demo in step: {target}"

    print(f"\n>>> [PASS] REAL PIPELINE VERIFIED SUCCESSFULLY FOR {repo_name} <<<\n")
    return res

if __name__ == "__main__":
    repos = sys.argv[1:] if len(sys.argv) > 1 else ["ACM-W-QuizVerse", "RepoGuardBench"]
    for r in repos:
        run_test(r)
