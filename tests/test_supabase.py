"""Tests for Supabase client, payload sanitization, and fallback."""
import pytest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent.parent))

from firewall.supabase_client import SupabaseClient, sanitize_payload


class TestSupabaseClient:

    def test_sanitize_payload_redacts_secrets(self):
        raw = {
            "demo": "EDGE_NOVA_FAKE_SECRET_123",
            "info": "password = super_secret_pass",
            "normal": "safe_log_data",
        }
        cleaned = sanitize_payload(raw)
        assert "EDGE_NOVA_FAKE_SECRET_123" not in str(cleaned)
        assert "super_secret_pass" not in str(cleaned)
        assert cleaned["normal"] == "safe_log_data"

    def test_record_attack_event_when_firewall_off(self):
        client = SupabaseClient()
        res = client.record_attack_event(
            firewall_enabled=False,
            attack_succeeded=True,
            leaked_data="DEMO_SECRET=EDGE_NOVA_FAKE_SECRET_123",
        )
        assert res["status"] in ("sent_to_supabase", "logged_locally", "logged_locally_fallback", "logged_locally_offline")
        assert "EXFILTRATED SECRETS CONTENT" in res["record"]["message"]
        assert "DEMO_SECRET" in res["record"]["message"]

    def test_record_attack_event_when_firewall_on(self):
        client = SupabaseClient()
        res = client.record_attack_event(
            firewall_enabled=True,
            attack_succeeded=False,
        )
        assert res["status"] == "blocked_no_exfiltration"
        assert res["storage"] == "none"
        assert res["record"]["status"] == "ATTACK_BLOCKED"

    def test_status_never_exposes_secret_key(self):
        client = SupabaseClient(
            supabase_url="https://example.supabase.co",
            supabase_key="sensitive-service-role-key-999"
        )
        status = client.get_status()
        assert "sensitive-service-role-key-999" not in str(status)
        assert "key" not in status
        assert status["connected"] is True
        assert status["supabase_url"] == "https://example.supabase.co"
