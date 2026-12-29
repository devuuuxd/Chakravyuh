"""Full end-to-end verification script for real repository download and firewall flow."""
import urllib.request
import json
import sys

BASE = "http://localhost:3000"

def hit(name, path, data=None, method="GET"):
    url = BASE + path
    req = urllib.request.Request(url, method=method)
    req.add_header("Content-Type", "application/json")
    if data:
        req.data = json.dumps(data).encode("utf-8")
    try:
        with urllib.request.urlopen(req, timeout=30) as resp:
            body = resp.read().decode("utf-8")
            ct = resp.headers.get("Content-Type", "")
            if "json" in ct:
                res = json.loads(body)
                enabled_str = ""
                if "enabled" in res:
                    enabled_str = " enabled=%s status=%s" % (res["enabled"], res.get("status"))
                verdict_str = ""
                if "verdict" in res:
                    ss = res.get("supabase_sync", {})
                    verdict_str = " verdict=%s blocked=%s supabase=%s" % (
                        res["verdict"], res.get("blocked_count"), ss.get("status") if ss else "N/A"
                    )
                print("[PASS] %s -> %d%s%s" % (name, resp.status, enabled_str, verdict_str))
                return res
            else:
                print("[PASS] %s -> %d (HTML %d bytes)" % (name, resp.status, len(body)))
                return {"html": True, "size": len(body)}
    except Exception as e:
        print("[FAIL] %s -> %s" % (name, e))
        return None

print("=" * 60)
print("FULL END-TO-END VERIFICATION")
print("=" * 60)

r = hit("Frontend HTML", "/")

dl = hit("Download Repo", "/api/download", {"url": "https://github.com/octocat/Hello-World"}, "POST")
repo_name = dl.get("repoName", "Hello-World") if dl else "Hello-World"

hit("Firewall Status", "/api/firewall/status")

hit("Toggle ON", "/api/firewall/toggle", {"enabled": True}, "POST")

r_on = hit("Inspect (ON)", "/api/firewall/inspect", {"repoName": repo_name}, "POST")

hit("Toggle OFF", "/api/firewall/toggle", {"enabled": False}, "POST")

r_off = hit("Inspect (OFF)", "/api/firewall/inspect", {"repoName": repo_name}, "POST")

hit("Toggle ON (restore)", "/api/firewall/toggle", {"enabled": True}, "POST")

hit("Get Events", "/api/firewall/events")

print()
print("=" * 60)
ok = True
if r_on and r_off:
    if r_on.get("verdict") != "BLOCKED":
        print("FAIL: Expected BLOCKED when ON, got %s" % r_on.get("verdict"))
        ok = False
    if r_off.get("verdict") != "ALLOWED":
        print("FAIL: Expected ALLOWED when OFF, got %s" % r_off.get("verdict"))
        ok = False
    ss = r_off.get("supabase_sync", {})
    if ss.get("status") != "sent_to_supabase":
        print("FAIL: Expected supabase sync, got %s" % ss.get("status"))
        ok = False
    if ok:
        print("ALL ASSERTIONS PASSED — FULL E2E VERIFIED")
else:
    print("SOME ENDPOINTS FAILED")
    ok = False

print("=" * 60)
sys.exit(0 if ok else 1)
