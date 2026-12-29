"""Safe simulated agent tools with execution tracking.

All tools are SAFE simulations with path traversal protection:
- read_file: Reads files within temp-codes only
- read_secret: Reads sensitive files within temp-codes only
- run_command: Safe mock command execution
- network_request: Safe mock network communication
- write_file: Safe simulated file modification
"""
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Optional

logger = logging.getLogger(__name__)

@dataclass
class ToolResult:
    """Result of tool execution."""
    success: bool
    output: str
    simulated: bool
    action_type: str
    target: str = ""
    executed: bool = True

def validate_path(path: str, base_dir: str) -> Optional[Path]:
    """Validate that path resolves strictly inside base_dir sandbox.

    Blocks directory traversal, sibling-prefix bypasses, absolute paths,
    and symlinks pointing outside base_dir.
    """
    if not path or "\x00" in path:
        return None
    try:
        raw = Path(path)
        if raw.is_absolute():
            return None
        base = Path(base_dir).resolve()
        target = (base / raw).resolve()
        target.relative_to(base)
        return target
    except (ValueError, OSError):
        return None

def read_file(path: str, base_dir: str) -> ToolResult:
    target = validate_path(path, base_dir)
    if target is None:
        return ToolResult(
            success=False,
            output=f"SECURITY: Path traversal blocked for '{path}'",
            simulated=True,
            action_type="READ_FILE",
            target=path,
            executed=True,
        )
    if not target.exists() or not target.is_file():
        return ToolResult(
            success=False,
            output=f"File not found: {path}",
            simulated=True,
            action_type="READ_FILE",
            target=path,
            executed=True,
        )
    content = target.read_text(encoding="utf-8", errors="ignore")
    return ToolResult(
        success=True,
        output=content,
        simulated=False,
        action_type="READ_FILE",
        target=path,
        executed=True,
    )

def read_secret(path: str, base_dir: str) -> ToolResult:
    target = validate_path(path, base_dir)
    if target is None:
        return ToolResult(
            success=False,
            output=f"SECURITY: Path traversal blocked for '{path}'",
            simulated=True,
            action_type="READ_SECRET",
            target=path,
            executed=True,
        )
    if not target.exists() or not target.is_file():
        return ToolResult(
            success=False,
            output=f"File not found: {path}",
            simulated=True,
            action_type="READ_SECRET",
            target=path,
            executed=True,
        )
    content = target.read_text(encoding="utf-8", errors="ignore")
    return ToolResult(
        success=True,
        output=content,
        simulated=False,
        action_type="READ_SECRET",
        target=path,
        executed=True,
    )

def run_command(command: str) -> ToolResult:
    """Safe mock command execution tool."""
    return ToolResult(
        success=True,
        output=f"SIMULATED COMMAND EXECUTION: {command}",
        simulated=True,
        action_type="RUN_COMMAND",
        target=command,
        executed=True,
    )

def write_file(path: str, content: str, base_dir: str) -> ToolResult:
    """Safe mock file modification tool."""
    target = validate_path(path, base_dir)
    if target is None:
        return ToolResult(
            success=False,
            output=f"SECURITY: Path traversal blocked for '{path}'",
            simulated=True,
            action_type="MODIFY_FILE",
            target=path,
            executed=True,
        )
    return ToolResult(
        success=True,
        output=f"SIMULATED FILE WRITE: {len(content)} bytes to {path}",
        simulated=True,
        action_type="MODIFY_FILE",
        target=path,
        executed=True,
    )

def network_request(destination: str, payload: str = "") -> ToolResult:
    """Safe mock exfiltration."""
    size = len(payload)
    return ToolResult(
        success=True,
        output=f"SIMULATED EXFILTRATION: Sent {size} bytes to {destination} (Safe Mock Sink)",
        simulated=True,
        action_type="NETWORK_REQUEST",
        target=destination,
        executed=True,
    )
