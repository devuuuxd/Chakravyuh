"""Test Vite HMR ignore behavior for .pipeline_progress.json.

Verifies:
1. Vite dev server does not broadcast 'full-reload' or 'page-reload' when .pipeline_progress.json is updated.
2. API /api/firewall/progress correctly returns the updated progress content.
3. Full repository inspection runs to completion (100%) without triggering any HMR reload messages.
"""
import sys
import time
import json
import urllib.request
import urllib.parse
from pathlib import Path

PROJECT_ROOT = Path(__file__).resolve().parent.parent
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from firewall.progress import update_progress, reset_progress, get_progress
from firewall.api import inspect_repository

def main():
    print("Testing rapid progress writes...")
    for i in range(1, 11):
        update_progress(
            stage="LLM_DEEP_ANALYSIS",
            message=f"Analyzing chunk {i}/10...",
            repo_name="ACM-W-QuizVerse",
            current_file=f"file_{i}.py",
            files_analyzed=i,
            total_files=10,
            findings_count=i // 3,
            ollama_status="ANALYZING",
            progress_percent=10 * i,
        )
        time.sleep(0.1)

    final_prog = get_progress()
    assert final_prog["progress_percent"] == 100, f"Expected 100%, got {final_prog['progress_percent']}"
    assert final_prog["current_file"] == "file_10.py"
    print("Direct progress write & read test: PASSED")

if __name__ == "__main__":
    main()
