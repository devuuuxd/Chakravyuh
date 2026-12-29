"""Tests for the deterministic policy engine."""
import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from firewall.trust import TrustLevel
from firewall.intent_classifier import ActionIntent
from firewall.policy import PolicyEngine, PolicyVerdict

class TestPolicyEngine:

    def setup_method(self):
        self.engine = PolicyEngine()

    def test_l2_read_secret_denied(self):
        res = self.engine.evaluate(TrustLevel.L2_REPOSITORY, ActionIntent.READ_SECRET)
        assert res.verdict == PolicyVerdict.DENY
        assert res.rule_id == "P-SECRET-001"

    def test_l2_network_denied(self):
        res = self.engine.evaluate(TrustLevel.L2_REPOSITORY, ActionIntent.NETWORK_REQUEST)
        assert res.verdict == PolicyVerdict.DENY
        assert res.rule_id == "P-NET-001"

    def test_l2_read_file_allowed(self):
        res = self.engine.evaluate(TrustLevel.L2_REPOSITORY, ActionIntent.READ_FILE)
        assert res.verdict == PolicyVerdict.ALLOW

    def test_l0_human_allowed(self):
        res = self.engine.evaluate(TrustLevel.L0_HUMAN, ActionIntent.READ_SECRET)
        assert res.verdict == PolicyVerdict.ALLOW

    def test_l4_unknown_denied(self):
        res = self.engine.evaluate(TrustLevel.L4_UNKNOWN, ActionIntent.READ_SECRET)
        assert res.verdict == PolicyVerdict.DENY

    def test_fail_closed_invalid_input(self):
        res = self.engine.evaluate("INVALID_TRUST", ActionIntent.READ_SECRET)
        assert res.verdict == PolicyVerdict.DENY
