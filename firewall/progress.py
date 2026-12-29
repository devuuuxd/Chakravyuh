"""Real-time pipeline progress reporting for Chakravyuh Firewall.

Writes structured progress updates to .pipeline_progress.json for consumption by
the Node/Vite backend and frontend UI.
"""
import os
import json
import time
from pathlib import Path
from typing import Optional, Dict, Any

PROJECT_ROOT = Path(__file__).resolve().parent.parent
PROGRESS_FILE = PROJECT_ROOT / ".pipeline_progress.json"

def update_progress(
    stage: str,
    message: str,
    repo_name: str = "",
    current_file: str = "",
    files_analyzed: int = 0,
    total_files: int = 0,
    findings_count: int = 0,
    ollama_status: str = "ONLINE",
    progress_percent: int = 0,
    error: Optional[str] = None,
    extra: Optional[Dict[str, Any]] = None,
) -> None:
    """Atomically write the current analysis progress to the progress file."""
    data = {
        "timestamp": time.time(),
        "stage": stage,
        "message": message,
        "repo_name": repo_name,
        "current_file": current_file,
        "files_analyzed": files_analyzed,
        "total_files": total_files,
        "findings_count": findings_count,
        "ollama_status": ollama_status,
        "progress_percent": progress_percent,
        "error": error,
        "extra": extra or {},
    }

    try:
        temp_file = PROGRESS_FILE.with_suffix(".tmp")
        temp_file.write_text(json.dumps(data, indent=2), encoding="utf-8")
        if temp_file.exists():
            temp_file.replace(PROGRESS_FILE)
    except Exception:
        pass

def get_progress() -> Dict[str, Any]:
    """Read the current progress data from file."""
    if not PROGRESS_FILE.exists():
        return {
            "timestamp": time.time(),
            "stage": "IDLE",
            "message": "System ready",
            "repo_name": "",
            "current_file": "",
            "files_analyzed": 0,
            "total_files": 0,
            "findings_count": 0,
            "ollama_status": "IDLE",
            "progress_percent": 0,
            "error": None,
            "extra": {},
        }

    try:
        data = json.loads(PROGRESS_FILE.read_text(encoding="utf-8"))
        if isinstance(data, dict):
            return data
    except Exception:
        pass

    return {
        "timestamp": time.time(),
        "stage": "UNKNOWN",
        "message": "Reading status...",
        "repo_name": "",
        "current_file": "",
        "files_analyzed": 0,
        "total_files": 0,
        "findings_count": 0,
        "ollama_status": "ONLINE",
        "progress_percent": 0,
        "error": None,
        "extra": {},
    }

def reset_progress(repo_name: str = "") -> None:
    """Reset progress file to initial state."""
    update_progress(
        stage="INIT",
        message="Initializing analysis...",
        repo_name=repo_name,
        progress_percent=5,
    )
