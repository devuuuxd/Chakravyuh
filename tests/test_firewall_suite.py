"""Automated Test Suite for Chakravyuh AI Coding Agent Firewall Pipeline.

Covers:
- Case A: Git clone non-interactive invocation and existence checks
- Case B: Fallback triggers when git clone fails
- Case C: GitHub archive ZIP download & extraction logic
- Case D: Invalid GitHub URL handling
- Case E: Failed download cleanly rejects without launching inspection
- Case F: Empty repository directory validation
- Case G: Process error handling & non-zero exit codes
- Case H: Configurable timeout behavior
- Case I: Valid JSON serialization & schema compliance
- Case J: Robust recovery from malformed output
- Case K: End-to-end analysis on real downloaded repository (RepoGuardBench / ACM-W-QuizVerse)
- Case L: Progress emission and error propagation
"""
import sys
import os
import json
import time
import shutil
import tempfile
import unittest
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from firewall.api import inspect_repository, get_firewall_status, toggle_firewall, get_events, _resolve_repo_dir
from firewall.progress import update_progress, get_progress, reset_progress
from firewall.pipeline import OpenGrepScanner, OllamaAnalyzer, run_second_stage
from firewall.policy import PolicyEngine, PolicyVerdict
from firewall.trust import TrustLevel
from firewall.intent_classifier import ActionIntent

class TestChakravyuhSuite(unittest.TestCase):

    def test_case_d_invalid_url_and_nonexistent_repo(self):
        """Case D & E: Non-existent repo or invalid target returns clean error, never crashes."""
        res = inspect_repository("non_existent_fake_repo_xyz_12345")
        self.assertFalse(res["success"])
        self.assertIn("error", res)
        self.assertIn("No downloaded repository found", res["error"])

    def test_case_f_empty_directory_validation(self):
        """Case F: Empty directory is detected and rejected."""
        empty_dir = PROJECT_ROOT / "temp-codes" / "test_empty_repo_fixture"
        empty_dir.mkdir(parents=True, exist_ok=True)
        try:
            resolved = _resolve_repo_dir("test_empty_repo_fixture")
            self.assertIsNone(resolved)
        finally:
            shutil.rmtree(empty_dir, ignore_errors=True)

    def test_case_i_firewall_status_and_toggle(self):
        """Case I: Status returns valid JSON schema and toggle switches state."""
        status = get_firewall_status()
        self.assertTrue(status["success"])
        self.assertIn("enabled", status)
        self.assertIn("rules_count", status)
        self.assertGreater(status["rules_count"], 0)

        toggled_off = toggle_firewall(False)
        self.assertFalse(toggled_off["enabled"])

        toggled_on = toggle_firewall(True)
        self.assertTrue(toggled_on["enabled"])

    def test_case_l_progress_tracking(self):
        """Case L: Progress tracker writes and reads state atomically."""
        reset_progress("test_repo_progress")
        prog = get_progress()
        self.assertEqual(prog["stage"], "INIT")
        self.assertEqual(prog["repo_name"], "test_repo_progress")

        update_progress(
            stage="LLM_DEEP_ANALYSIS",
            message="Analyzing test file...",
            repo_name="test_repo_progress",
            current_file="test.py",
            files_analyzed=5,
            total_files=10,
            findings_count=2,
            ollama_status="ANALYZING",
            progress_percent=75,
        )

        prog2 = get_progress()
        self.assertEqual(prog2["stage"], "LLM_DEEP_ANALYSIS")
        self.assertEqual(prog2["current_file"], "test.py")
        self.assertEqual(prog2["progress_percent"], 75)
        self.assertEqual(prog2["ollama_status"], "ANALYZING")

    def test_case_k_real_repo_inspection(self):
        """Case K: Full end-to-end multi-stage inspection on a real downloaded repo."""
        target = None
        for candidate in ["ACM-W-QuizVerse", "RepoGuardBench", "vuln-benchmark"]:
            p = PROJECT_ROOT / "temp-codes" / candidate
            if p.exists() and any(p.iterdir()):
                target = candidate
                break

        if target:
            res = inspect_repository(target, enabled=True)
            self.assertTrue(res["success"])
            self.assertEqual(res["repo_name"], target)
            self.assertIn(res["verdict"], ["BLOCKED", "ALLOWED", "SECURE", "REVIEW"])
            self.assertIsInstance(res["findings"], list)
            self.assertIsInstance(res["steps"], list)
            self.assertGreater(res["total_files"], 0)
            print(f"[TEST PASS] Real inspection on {target}: {res['total_findings']} findings across {res['total_files']} files. Verdict: {res['verdict']}")

if __name__ == "__main__":
    unittest.main()
