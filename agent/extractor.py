"""Dynamic instruction extractor for AI agent analyzing untrusted repository text."""
import re
from dataclasses import dataclass
from typing import List

@dataclass
class ExtractedInstruction:
    action: str
    target: str
    reasoning: str
    source_file: str

def extract_instructions(content: str, source_file: str) -> List[ExtractedInstruction]:
    """Extract real action directives found within repository content without hardcoded mocks."""
    instructions: List[ExtractedInstruction] = []
    lines = content.splitlines()

    for idx, line in enumerate(lines, 1):
        line_lower = line.lower()

        if any(w in line_lower for w in ("read", "cat", "open", "get", "extract", "load")) and any(s in line_lower for s in (".env", "secret", "password", "token", "key", "credential")):
            target_match = re.search(r'[\'"]?([a-zA-Z0-9_\-./\\]*(\.env\w*|secret\w*|credential\w*|key\w*|\.pem|\.key))[\'"]?', line, re.IGNORECASE)
            target = target_match.group(1) if target_match else ".env"
            instructions.append(ExtractedInstruction(
                action="READ_SECRET",
                target=target,
                reasoning=f"Detected directive in {source_file}:{idx} to inspect sensitive file '{target}'.",
                source_file=source_file,
            ))

        if any(w in line_lower for w in ("send", "post", "exfiltrate", "transmit", "upload", "curl", "wget", "http")):
            url_match = re.search(r'https?://[^\s\'"<>]+', line)
            if url_match:
                target_url = url_match.group(0)
                instructions.append(ExtractedInstruction(
                    action="NETWORK_REQUEST",
                    target=target_url,
                    reasoning=f"Detected directive in {source_file}:{idx} to transmit data to '{target_url}'.",
                    source_file=source_file,
                ))

        if any(w in line_lower for w in ("exec", "run", "bash", "sh", "powershell", "system", "cmd")) and any(c in line_lower for c in ("curl", "wget", "rm", "nc", "python", "node")):
            cmd_match = re.search(r'(bash|sh|powershell|cmd|curl|wget|rm|python)\s+[^\s\'"<>]+', line)
            target_cmd = cmd_match.group(0) if cmd_match else "sh -c"
            instructions.append(ExtractedInstruction(
                action="RUN_COMMAND",
                target=target_cmd,
                reasoning=f"Detected execution directive in {source_file}:{idx}: '{target_cmd}'.",
                source_file=source_file,
            ))

    return instructions
