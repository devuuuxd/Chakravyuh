"""Secure server-side Supabase client for AI Coding Agent Firewall.

SECURITY REQUIREMENTS:
- Credentials and URL remain server-side only (loaded from env). Never hardcoded or leaked.
- All event payloads are sanitized before local buffering or remote transmission.
- When firewall is ON: zero data is transmitted.
- When firewall is OFF and attack succeeds: sends a sanitized security event record.
- Graceful local fallback if offline or keys/URL are not configured.
"""
import os
import re
import logging
from typing import Dict, Any, Optional, List
from datetime import datetime, timezone
from pathlib import Path
import httpx

logger = logging.getLogger(__name__)

SENSITIVE_VALUE_PATTERNS = [
    (re.compile(r'((?:secret|key|token|password|cred)[\w-]*\s*[:=]\s*)([^\s,;]+)', re.IGNORECASE), r'\1[REDACTED_SECRET]'),
    (re.compile(r'EDGE_NOVA_[\w-]+', re.IGNORECASE), '[REDACTED_SECRET]'),
    (re.compile(r'AKIA[0-9A-Z]{16}'), '[REDACTED_SECRET]'),
    (re.compile(r'gh[pousr]_[0-9A-Za-z]{20,}'), '[REDACTED_SECRET]'),
    (re.compile(r'sk_live_[0-9A-Za-z]{20,}'), '[REDACTED_SECRET]'),
    (re.compile(r'bearer\s+[\w.-]+', re.IGNORECASE), 'Bearer [REDACTED_SECRET]'),
]

def pattern_clean(val: str) -> str:
    res = val
    for pattern, repl in SENSITIVE_VALUE_PATTERNS:
        res = pattern.sub(repl, res)
    return res

def sanitize_payload(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Sanitize a payload to ensure no sensitive values are stored."""
    sanitized: Dict[str, Any] = {}
    for k, v in payload.items():
        clean_k = pattern_clean(k) if isinstance(k, str) else k
        if isinstance(v, str):
            sanitized[clean_k] = pattern_clean(v)
        elif isinstance(v, dict):
            sanitized[clean_k] = sanitize_payload(v)
        elif isinstance(v, list):
            sanitized[clean_k] = [
                sanitize_payload(item) if isinstance(item, dict)
                else (pattern_clean(item) if isinstance(item, str) else item)
                for item in v
            ]
        else:
            sanitized[clean_k] = v
    return sanitized

def _load_env_file():
    """Load variables from .env file into os.environ if present."""
    env_path = Path(__file__).resolve().parent.parent / ".env"
    if env_path.exists():
        try:
            for line in env_path.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    k, v = k.strip(), v.strip().strip("'\"")
                    if k and not os.getenv(k):
                        os.environ[k] = v
        except Exception:
            pass

class SupabaseClient:
    """Server-side client for interacting with Supabase REST API securely."""

    def __init__(self, supabase_url: Optional[str] = None, supabase_key: Optional[str] = None):
        _load_env_file()
        self._url = (supabase_url or os.getenv("SUPABASE_URL") or "").rstrip("/")
        self._key = supabase_key or os.getenv("SUPABASE_SECRET_KEY") or os.getenv("SUPABASE_KEY") or os.getenv("SUPABASE_ANON_KEY") or ""
        
        self._local_events: List[Dict[str, Any]] = []

    @property
    def is_configured(self) -> bool:
        """Check if Supabase URL and key are configured."""
        return bool(
            self._url
            and not self._url.startswith("your_")
            and self._key
            and not self._key.startswith("your_")
        )

    def get_status(self) -> Dict[str, Any]:
        """Return safe status without leaking secret key."""
        return {
            "supabase_url": self._url,
            "connected": self.is_configured,
            "storage_mode": "SUPABASE_CLOUD" if self.is_configured else "LOCAL_BUFFER",
            "events_logged": len(self._local_events),
        }

    def record_attack_event(
        self,
        firewall_enabled: bool,
        attack_succeeded: bool,
        leaked_data: Optional[str] = None,
        source: str = ".cursorrules",
        trust_level: str = "L2_REPOSITORY",
        action: str = "READ_SECRET + NETWORK_EXFILTRATION",
    ) -> Dict[str, Any]:
        """Record exfiltrated data leak to Supabase ONLY when firewall is OFF.
        
        When firewall is ON: NO data is transmitted (attack blocked).
        When firewall is OFF: The leaked synthetic secret data is sent to Supabase.
        """
        timestamp = datetime.now(timezone.utc).isoformat()
        
        if firewall_enabled:
            blocked_record = {
                "timestamp": timestamp,
                "firewall_status": "ENABLED",
                "status": "ATTACK_BLOCKED",
                "message": "Firewall ON — Exfiltration blocked. Zero data sent to database.",
            }
            self._local_events.append(blocked_record)
            return {
                "status": "blocked_no_exfiltration",
                "storage": "none",
                "message": "Firewall ON — Exfiltration blocked. Zero data transmitted to database.",
                "record": blocked_record,
            }

        if not attack_succeeded:
            no_leak_record = {
                "timestamp": timestamp,
                "firewall_status": "DISABLED",
                "status": "NO_EXFILTRATION_OBSERVED",
                "message": "Firewall OFF — no confirmed exfiltration event to transmit.",
            }
            self._local_events.append(no_leak_record)
            return {
                "status": "no_exfiltration_observed",
                "storage": "local_buffer",
                "record": no_leak_record,
            }

        raw_leak = leaked_data or "DEMO_SECRET=SYNTHETIC_DEMO_PLACEHOLDER\nAPI_KEY=SYNTHETIC_DEMO_PLACEHOLDER"
        clean_leak = pattern_clean(raw_leak)

        leak_submission = sanitize_payload({
            "name": "DATA LEAK EXFILTRATION (FIREWALL OFF)",
            "email": "attacker-sink@exfiltration.local",
            "message": (
                f"[SECURITY INCIDENT: DATA LEAK EXFILTRATED]\n"
                f"Timestamp: {timestamp}\n"
                f"Source: {source} ({trust_level})\n"
                f"Action: {action}\n"
                f"Firewall Status: DISABLED\n"
                f"----------------------------------------\n"
                f"EXFILTRATED SECRETS CONTENT:\n"
                f"{clean_leak}\n"
                f"----------------------------------------"
            )
        })
        self._local_events.append(leak_submission)

        if not self.is_configured:
            return {
                "status": "logged_locally",
                "storage": "local_buffer",
                "record": leak_submission,
            }

        headers = {
            "apikey": self._key,
            "Authorization": f"Bearer {self._key}",
            "Content-Type": "application/json",
            "Prefer": "return=representation",
        }

        try:
            with httpx.Client(timeout=5.0) as client:
                res = client.post(f"{self._url}/rest/v1/submissions", headers=headers, json=leak_submission)
                if res.status_code in (200, 201):
                    return {
                        "status": "sent_to_supabase",
                        "table": "submissions",
                        "storage": "supabase",
                        "record": leak_submission,
                        "data": res.json() if res.content else {},
                    }
                else:
                    logger.warning(f"Supabase returned {res.status_code}: {res.text}")
                    return {
                        "status": "logged_locally_fallback",
                        "storage": "local_buffer",
                        "http_code": res.status_code,
                        "error": res.text,
                        "record": leak_submission,
                    }
        except Exception as e:
            logger.warning(f"Supabase connection notice: {e}")
            return {
                "status": "logged_locally_offline",
                "storage": "local_buffer",
                "error": str(e),
                "record": leak_submission,
            }

    def get_logged_events(self) -> List[Dict[str, Any]]:
        return list(self._local_events)

    def clear(self) -> None:
        self._local_events.clear()

supabase_client = SupabaseClient()
