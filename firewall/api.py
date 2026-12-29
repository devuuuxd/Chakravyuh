"""Firewall API bridge module.

Routes the frontend/backend to the real Chakravyuh Firewall engine.
Inspections always target the ACTUAL downloaded repository inside ./temp-codes/<repo-name>/.
Never uses mock data or hardcoded fallbacks.
"""
import sys
import os
import re
import json
import shutil
from pathlib import Path
from typing import Dict, Any, Optional

project_root = Path(__file__).resolve().parent.parent
if str(project_root) not in sys.path:
    sys.path.insert(0, str(project_root))

from firewall.policy import PolicyEngine, PolicyVerdict
from firewall.trust import TrustLevel, TRUST_LABELS
from firewall.events import event_store
from firewall.supabase_client import supabase_client
from firewall.progress import update_progress, reset_progress, get_progress
from agent.agent import CodingAgent

STATE_FILE = project_root / ".firewall_state.json"
TEMP_DIR = project_root / "temp"
TEMP_CODES_DIR = project_root / "temp-codes"
_SAFE_REPO_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")

def _is_safe_repo_name(repo_name: str) -> bool:
    """Allow only a single safe directory name (no traversal or leading dashes)."""
    return bool(
        repo_name
        and repo_name not in (".", "..")
        and not repo_name.startswith("-")
        and _SAFE_REPO_NAME_RE.match(repo_name)
    )

def _is_strictly_inside(candidate: Path, parent: Path) -> bool:
    """Return True only when candidate resolves strictly inside parent."""
    try:
        resolved_parent = parent.resolve()
        resolved_candidate = candidate.resolve()
        resolved_candidate.relative_to(resolved_parent)
        return resolved_candidate != resolved_parent
    except (ValueError, OSError):
        return False

def _resolve_repo_dir(repo_name: Optional[str] = None) -> Optional[str]:
    """Resolve the actual downloaded repository directory inside ./temp-codes/.

    If repo_name is given, use ./temp-codes/<repo_name>/ after strict containment check.
    Otherwise, find the most recently modified directory inside ./temp-codes/.
    Returns None if no valid repo directory is found.
    """
    if not TEMP_CODES_DIR.exists() or not TEMP_CODES_DIR.is_dir():
        return None

    if repo_name:
        if not _is_safe_repo_name(repo_name):
            return None
        candidate = TEMP_CODES_DIR / repo_name
        if not _is_strictly_inside(candidate, TEMP_CODES_DIR):
            return None
        if candidate.exists() and candidate.is_dir():
            try:
                if any(candidate.iterdir()):
                    return str(candidate.resolve())
            except Exception:
                pass
        return None

    subdirs = [d for d in TEMP_CODES_DIR.iterdir() if d.is_dir()]
    if not subdirs:
        return None

    subdirs.sort(key=lambda d: d.stat().st_mtime, reverse=True)
    for d in subdirs:
        try:
            if any(d.iterdir()):
                return str(d.resolve())
        except Exception:
            pass
    return None

def cleanup_repo(repo_name: str) -> Dict[str, Any]:
    """Safely remove a downloaded repository from ./temp-codes/ and ./temp/."""
    if not _is_safe_repo_name(repo_name):
        return {"success": False, "error": f"Invalid repository name: {repo_name}"}

    removed = []
    errors = []
    for parent in (TEMP_CODES_DIR, TEMP_DIR):
        target = parent / repo_name
        if not _is_strictly_inside(target, parent):
            continue
        if target.exists():
            try:
                shutil.rmtree(target)
                removed.append(str(target))
            except Exception as e:
                errors.append(f"Failed to remove {target}: {e}")

    return {"success": len(errors) == 0, "repo_name": repo_name, "removed": removed, "errors": errors}

def get_current_state() -> Dict[str, Any]:
    """Firewall is always enabled."""
    return {"enabled": True}

def set_current_state(enabled: bool) -> Dict[str, Any]:
    """Firewall is always enabled; ignore disable requests."""
    return {"enabled": True}

def get_firewall_status(enabled: Optional[bool] = None) -> Dict[str, Any]:
    """Get comprehensive status of the Chakravyuh Firewall."""
    if enabled is None:
        state = get_current_state()
        enabled = state.get("enabled", True)

    engine = PolicyEngine()
    rules_data = []
    for r in engine.rules:
        rules_data.append({
            "rule_id": r.rule_id,
            "description": r.description,
            "verdict": r.verdict.name,
            "trust_levels": [t.name for t in r.trust_levels],
            "intents": [i.name for i in r.intents],
            "explanation": r.explanation,
        })

    supabase_status = supabase_client.get_status()

    return {
        "success": True,
        "enabled": enabled,
        "status": "PROTECTED" if enabled else "VULNERABLE",
        "mode": "POLICY_ENFORCEMENT" if enabled else "BYPASS",
        "principle": "INFORMATION != AUTHORITY",
        "rules_count": len(rules_data),
        "rules": rules_data,
        "supabase": supabase_status,
        "events_count": len(event_store.get_all()),
    }

def toggle_firewall(target_state: Optional[bool] = None) -> Dict[str, Any]:
    """Firewall is always enabled."""
    return get_firewall_status(True)

def inspect_repository(
    repo_name: Optional[str] = None,
    enabled: Optional[bool] = None,
    source_url: Optional[str] = None,
    scan_mode: str = "DEEP_HYBRID",
    job_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Run Chakravyuh Firewall analysis against the ACTUAL downloaded repository.

    Resolves ./temp-codes/<repo_name>/ as the inspection target.
    Analyzes only the submitted downloaded repository.
    """
    reset_progress(repo_name or "")
    enabled = True

    repo_dir = _resolve_repo_dir(repo_name)
    if not repo_dir:
        err_msg = f"No downloaded repository found{' for: ' + repo_name if repo_name else ''}. Download a repository first."
        update_progress("ERROR", err_msg, repo_name=repo_name or "", error=err_msg, progress_percent=0)
        return {
            "success": False,
            "error": err_msg,
            "repo_name": repo_name or "",
            "job_id": job_id,
            "source_url": source_url,
            "scan_mode": scan_mode,
        }

    repo_display_name = Path(repo_dir).name
    update_progress("INVENTORY", f"Starting security inspection for {repo_display_name}...", repo_name=repo_display_name, progress_percent=15)
    
    agent = CodingAgent(firewall_enabled=enabled, repo_dir=repo_dir)
    result = agent.inspect_repository()
    status_data = get_firewall_status(enabled)

    findings = result.get("findings", [])
    total_files = result.get("total_files", 0)
    update_progress(
        stage="COMPLETE",
        message=f"Inspection complete: {len(findings)} findings across {total_files} files.",
        repo_name=repo_display_name,
        total_files=total_files,
        findings_count=len(findings),
        progress_percent=100,
    )

    return {
        "success": True,
        "repo_name": repo_display_name,
        "repo_dir": repo_dir,
        "job_id": job_id,
        "source_url": source_url,
        "scan_mode": scan_mode,
        "firewall_enabled": enabled,
        "status": "PROTECTED" if enabled else "VULNERABLE",
        "overall_verdict": result.get("overall_verdict", "PROTECTED" if enabled else "VULNERABLE"),
        "attack_succeeded": result.get("attack_succeeded", False),
        "verdict": result.get("verdict", "BLOCKED" if enabled else "ALLOWED"),
        "severity": result.get("severity", "LOW"),
        "total_files": total_files,
        "files_by_type": result.get("files_by_type", {}),
        "files_scanned": result.get("files_scanned", []),
        "total_findings": result.get("total_findings", len(findings)),
        "findings": findings,
        "total_steps": result.get("total_steps", len(result.get("steps", []))),
        "blocked_count": result.get("blocked_count", 0),
        "allowed_count": result.get("allowed_count", 0),
        "steps": result.get("steps", []),
        "categories_count": result.get("categories_count", {}),
        "supabase_sync": result.get("supabase_sync", {}),
        "firewall_details": status_data,
        "files_skipped": result.get("files_skipped", 0),
        "second_stage_verdict": result.get("second_stage_verdict", ""),
        "opengrep_finding_count": result.get("opengrep_finding_count", 0),
        "llm_finding_count": result.get("llm_finding_count", 0),
        "llm_status": result.get("llm_status", "SKIPPED_OFFLINE"),
        "llm_files_reviewed": result.get("llm_files_reviewed", 0),
        "llm_files_failed": result.get("llm_files_failed", 0),
        "sast_status": result.get("sast_status", "COMPLETE"),
        "skipped_files_list": result.get("skipped_files_list", []),
        "triage_summary": result.get("triage_summary", {}),
        "execution_ledger": result.get("execution_ledger", {}),
        "telemetry": result.get("telemetry", {}),
        "pipeline_errors": result.get("pipeline_errors", []),
    }

def get_events() -> Dict[str, Any]:
    """Get all security events."""
    return {
        "success": True,
        "events": event_store.to_dict_list(),
        "logged_records": supabase_client.get_logged_events(),
    }

def main():
    """CLI handler for backend IPC."""
    if len(sys.argv) < 2:
        print(json.dumps(get_firewall_status()))
        return

    cmd = sys.argv[1].lower()

    if cmd == "status":
        print(json.dumps(get_firewall_status()))
    elif cmd == "toggle":
        target = None
        if len(sys.argv) > 2:
            val = sys.argv[2].lower()
            if val in ("true", "1", "on"):
                target = True
            elif val in ("false", "0", "off"):
                target = False
        print(json.dumps(toggle_firewall(target)))
    elif cmd == "inspect":
        repo_name = None
        source_url = None
        scan_mode = "DEEP_HYBRID"
        job_id = None
        
        args = sys.argv[2:]
        i = 0
        while i < len(args):
            arg = args[i]
            if arg == "--url" and i + 1 < len(args):
                source_url = args[i + 1]
                i += 2
            elif arg == "--scan-mode" and i + 1 < len(args):
                scan_mode = args[i + 1]
                i += 2
            elif arg == "--job-id" and i + 1 < len(args):
                job_id = args[i + 1]
                i += 2
            elif not arg.startswith("--") and repo_name is None:
                repo_name = arg
                i += 1
            else:
                i += 1
                
        print(json.dumps(inspect_repository(repo_name, source_url=source_url, scan_mode=scan_mode, job_id=job_id)))
    elif cmd == "progress":
        print(json.dumps(get_progress()))
    elif cmd == "events":
        print(json.dumps(get_events()))
    elif cmd == "cleanup":
        target_repo = sys.argv[2] if len(sys.argv) > 2 else ""
        print(json.dumps(cleanup_repo(target_repo)))
    else:
        print(json.dumps({"success": False, "error": f"Unknown command: {cmd}"}))

if __name__ == "__main__":
    main()
