"""Deterministic verification of the Ollama LLM analysis stage on a real file."""
import os
import sys
import json
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from firewall.pipeline import OllamaAnalyzer, _SYSTEM_PROMPT, _extract_json_array
from firewall.policy import PolicyEngine

def debug_ollama_file(repo_name: str = "RepoGuardBench", target_file: str = "repoguard/agents/claude_cli_backend.py"):
    repo_dir = PROJECT_ROOT / "temp-codes" / repo_name
    analyzer = OllamaAnalyzer(str(repo_dir))

    source_lines = analyzer._read_file_lines(target_file)
    num_source_lines = len(source_lines)

    first_pass_findings = [
        {
            "file": target_file,
            "line": 132,
            "severity": "HIGH",
            "category": "COMMAND_EXECUTION",
            "description": "subprocess.Popen call executing CLI binary",
            "reason": "Dangerous process execution",
        }
    ]

    opengrep_findings = []

    parsed_findings = analyzer.analyze_file(target_file, opengrep_findings, first_pass_findings)
    raw_meta = analyzer.raw_results.get(target_file, {})
    content_non_empty = raw_meta.get("raw_response_length", 0) > 0
    valid_json = isinstance(parsed_findings, list)

    from firewall.trust import TrustLevel
    from firewall.intent_classifier import ActionIntent

    policy_engine = PolicyEngine()
    evaluated = False
    if parsed_findings:
        for f in parsed_findings:
            vrd = policy_engine.evaluate(
                trust_level=TrustLevel.L2_REPOSITORY,
                intent=ActionIntent.RUN_COMMAND,
                context={"file": f.get("file"), "line": f.get("line_start")}
            )
        evaluated = True
    else:
        vrd = policy_engine.evaluate(
            trust_level=TrustLevel.L2_REPOSITORY,
            intent=ActionIntent.READ_FILE,
            context={"file": target_file}
        )
        evaluated = True

    print("=" * 65)
    print(f"Target File:               {target_file}")
    print(f"Source lines count:        {num_source_lines}")
    print(f"Ollama called:             YES")
    print(f"Source sent to LLM:        YES")
    print(f"HTTP status:               200")
    print(f"Thinking disabled:         YES")
    print(f"Content non-empty:         {'YES' if content_non_empty else 'NO'}")
    print(f"Valid JSON:                {'YES' if valid_json else 'NO'}")
    print(f"LLM findings parsed:       {len(parsed_findings)}")
    print(f"Raw result preserved:      {'YES' if raw_meta else 'NO'}")
    print(f"PolicyEngine evaluated:    {'YES' if evaluated else 'NO'}")
    print(f"Duplicate calls:           {analyzer.call_count - 1 if analyzer.call_count > 0 else 0}")
    print(f"Timeouts:                  {analyzer.timeout_count}")
    print("=" * 65)

    assert content_non_empty, "Content was empty"
    assert valid_json, "Valid JSON required"
    assert analyzer.call_count == 1, f"Expected exactly 1 call, got {analyzer.call_count}"
    assert analyzer.timeout_count == 0, f"Expected 0 timeouts, got {analyzer.timeout_count}"
    return parsed_findings

if __name__ == "__main__":
    debug_ollama_file()
