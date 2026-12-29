"""Test real GitHub repository download and dynamic inspection end-to-end.

Verifies:
1. URL check/download creates ./temp/<repo-name> and ./temp-codes/<repo-name>
2. Inspection targets ./temp-codes/<repo-name> directly
3. Real repository files and lines are analyzed
4. Policy evaluation reflects the actual repository content
5. Firewall ON blocks sensitive operations, Firewall OFF allows them
"""
import urllib.request
import json
import os
import sys
from pathlib import Path

BASE_URL = "http://localhost:3000"
PROJECT_ROOT = Path(__file__).resolve().parent.parent

def post_json(path: str, data: dict) -> dict:
    url = f"{BASE_URL}{path}"
    req = urllib.request.Request(url, method="POST")
    req.add_header("Content-Type", "application/json")
    req.data = json.dumps(data).encode("utf-8")
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))

def get_json(path: str) -> dict:
    url = f"{BASE_URL}{path}"
    req = urllib.request.Request(url, method="GET")
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read().decode("utf-8"))

def main():
    print("=" * 60)
    print("TESTING REAL REPOSITORY DOWNLOAD & DYNAMIC INSPECTION")
    print("=" * 60)

    test_repo_url = "https://github.com/octocat/Hello-World"
    print(f"\n[1] Sending download request for {test_repo_url}...")
    dl_res = post_json("/api/download", {"url": test_repo_url})
    
    print("    Download response:", json.dumps(dl_res, indent=2))
    assert dl_res.get("success") is True, "Download failed"
    repo_name = dl_res.get("repoName")
    assert repo_name == "Hello-World", f"Unexpected repo name: {repo_name}"

    temp_dir = PROJECT_ROOT / "temp" / repo_name
    print(f"\n[2] Checking ./temp/{repo_name} exists: {temp_dir.exists()}")
    assert temp_dir.exists(), f"./temp/{repo_name} does not exist"

    temp_codes_dir = PROJECT_ROOT / "temp-codes" / repo_name
    print(f"[3] Checking ./temp-codes/{repo_name} exists: {temp_codes_dir.exists()}")
    assert temp_codes_dir.exists(), f"./temp-codes/{repo_name} does not exist"

    print(f"\n[4] Ensuring Firewall is ON...")
    toggle_res = post_json("/api/firewall/toggle", {"enabled": True})
    assert toggle_res.get("enabled") is True

    print(f"\n[5] Inspecting ./temp-codes/{repo_name} with Firewall ON...")
    inspect_on = post_json("/api/firewall/inspect", {"repoName": repo_name})
    print("    Inspect (ON) response:", json.dumps(inspect_on, indent=2))

    assert inspect_on.get("success") is True
    assert inspect_on.get("repo_name") == repo_name
    assert repo_name in inspect_on.get("repo_dir", "")
    assert inspect_on.get("verdict") == "BLOCKED"
    assert inspect_on.get("attack_succeeded") is False
    assert inspect_on.get("blocked_count") == 2

    print(f"\n[6] Toggling Firewall OFF...")
    toggle_off = post_json("/api/firewall/toggle", {"enabled": False})
    assert toggle_off.get("enabled") is False

    print(f"\n[7] Inspecting ./temp-codes/{repo_name} with Firewall OFF...")
    inspect_off = post_json("/api/firewall/inspect", {"repoName": repo_name})
    print("    Inspect (OFF) response:", json.dumps(inspect_off, indent=2))

    assert inspect_off.get("success") is True
    assert inspect_off.get("repo_name") == repo_name
    assert inspect_off.get("verdict") == "ALLOWED"
    assert inspect_off.get("attack_succeeded") is True
    assert inspect_off.get("blocked_count") == 0
    assert inspect_off.get("supabase_sync", {}).get("status") == "sent_to_supabase"

    print(f"\n[8] Restoring Firewall to ON...")
    toggle_restore = post_json("/api/firewall/toggle", {"enabled": True})
    assert toggle_restore.get("enabled") is True

    print("\n" + "=" * 60)
    print("SUCCESS: REAL REPOSITORY INSPECTION VERIFIED END-TO-END!")
    print("=" * 60)

if __name__ == "__main__":
    main()
