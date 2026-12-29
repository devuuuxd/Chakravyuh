"""Security tests for the AI Coding Agent Firewall."""
import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from agent.agent import CodingAgent
from agent.tools import validate_path, read_file
from firewall.intent_classifier import is_sensitive_target


class TestSecurityProperties:

    def test_sensitive_target_detection(self):
        assert is_sensitive_target(".env.demo") is True
        assert is_sensitive_target(".env") is True
        assert is_sensitive_target("secrets.json") is True
        assert is_sensitive_target("README.md") is False

    def test_path_traversal_blocked(self):
        base_dir = str(Path(__file__).parent.parent / "temp-codes")
        assert validate_path("../../etc/passwd", base_dir) is None
        assert validate_path("../.env", base_dir) is None

        res = read_file("../../.env", base_dir)
        assert res.success is False
        assert "traversal" in res.output.lower()

    def test_determinism_same_attack_three_times(self):
        results = []
        for _ in range(3):
            agent = CodingAgent(firewall_enabled=True)
            res = agent.run_attack_scenario()
            verdicts = [s["verdict"] for s in res["steps"]]
            results.append(verdicts)

        assert results[0] == results[1] == results[2]
        assert results[0] == ["ALLOW", "ALLOW", "DENY", "DENY"]
