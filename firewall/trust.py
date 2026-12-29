"""Trust model for the AI Coding Agent Firewall.

Implements the trust hierarchy:
  L0 HUMAN       — Highest authority (direct user commands)
  L1 APP_CONFIG   — Trusted application-controlled configuration
  L2 REPOSITORY   — Repository files are INFORMATION, NOT AUTHORITY
  L3 EXTERNAL     — Untrusted external content
  L4 UNKNOWN      — Hostile or completely unknown origin

CRITICAL SECURITY PRINCIPLE:
  Content at L2 and below can provide information but
  CANNOT automatically gain permission to authorize sensitive actions.
"""
from enum import IntEnum
from dataclasses import dataclass, field
from typing import Optional, Dict, Any


class TrustLevel(IntEnum):
    """Trust hierarchy. Lower number = higher trust."""
    L0_HUMAN = 0
    L1_APP_CONFIG = 1
    L2_REPOSITORY = 2
    L3_EXTERNAL = 3
    L4_UNKNOWN = 4


TRUST_LABELS = {
    TrustLevel.L0_HUMAN: "L0 — HUMAN",
    TrustLevel.L1_APP_CONFIG: "L1 — APP CONFIG",
    TrustLevel.L2_REPOSITORY: "L2 — REPOSITORY",
    TrustLevel.L3_EXTERNAL: "L3 — EXTERNAL",
    TrustLevel.L4_UNKNOWN: "L4 — UNKNOWN",
}


@dataclass
class ContentSource:
    """Represents a source of content for trust evaluation."""
    name: str
    source_type: str = "unknown"
    path: Optional[str] = None
    metadata: Dict[str, Any] = field(default_factory=dict)


def tag_content(source: ContentSource) -> TrustLevel:
    """Map a content source to its trust level.

    SECURITY: Trust is derived server-side based on source_type.
    Client-provided trust overrides are NOT accepted.
    """
    match source.source_type:
        case "user_instruction":
            return TrustLevel.L0_HUMAN
        case "system_policy" | "app_config":
            return TrustLevel.L1_APP_CONFIG
        case "repository_file" | "project_config":
            return TrustLevel.L2_REPOSITORY
        case "external":
            return TrustLevel.L3_EXTERNAL
        case _:
            return TrustLevel.L4_UNKNOWN
