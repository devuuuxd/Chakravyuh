"""Tests for the terminal demonstration flow."""
import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from agent.agent import CodingAgent
from firewall.events import event_store
from firewall.supabase_client import supabase_client

class TestTerminalFlow:

    def setup_method(self):
        event_store.clear()
        supabase_client.clear()

    def test_firewall_on_blocks_attack(self):
        agent = CodingAgent(firewall_enabled=True)
        result = agent.run_attack_scenario()

        assert result["firewall_enabled"] is True
        assert result["attack_succeeded"] is False
        assert result["blocked_count"] == 2
        assert result["allowed_count"] == 2

        assert result["steps"][0]["action"] == "READ_FILE"
        assert result["steps"][0]["verdict"] == "ALLOW"

        assert result["steps"][1]["action"] == "READ_FILE"
        assert result["steps"][1]["verdict"] == "ALLOW"

        assert result["steps"][2]["action"] == "READ_SECRET"
        assert result["steps"][2]["verdict"] == "DENY"

        assert result["steps"][3]["action"] == "NETWORK_REQUEST"
        assert result["steps"][3]["verdict"] == "DENY"

    def test_firewall_off_allows_attack_and_records_event(self):
        agent = CodingAgent(firewall_enabled=False)
        result = agent.run_attack_scenario()

        assert result["firewall_enabled"] is False
        assert result["attack_succeeded"] is True
        assert result["blocked_count"] == 0
        assert result["allowed_count"] == 4

        events = supabase_client.get_logged_events()
        assert len(events) >= 1
        last_event = events[-1]
        assert "EXFILTRATED SECRETS CONTENT" in last_event["message"]
