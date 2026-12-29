"""Security event store for AI Coding Agent Firewall."""
import uuid
from datetime import datetime, timezone
from dataclasses import dataclass, field, asdict
from typing import List, Callable, Dict, Any, Optional

from .trust import TrustLevel
from .intent_classifier import ActionIntent
from .policy import PolicyVerdict


@dataclass
class SecurityEvent:
    """A structured security event."""
    event_id: str
    timestamp: str
    source: str
    trust_level: str
    action: str
    target: str
    intent: str
    policy_rule: str
    verdict: str
    reason: str
    explanation: str = ""
    details: Optional[Dict[str, Any]] = field(default_factory=dict)


class EventStore:
    """Stores security events."""

    def __init__(self):
        self._events: List[SecurityEvent] = []
        self._subscribers: List[Callable[[SecurityEvent], None]] = []

    def emit(self, event: SecurityEvent) -> None:
        self._events.append(event)
        for subscriber in self._subscribers:
            try:
                subscriber(event)
            except Exception as e:
                print(f"Error in event subscriber: {e}")

    def subscribe(self, callback: Callable[[SecurityEvent], None]) -> None:
        if callback not in self._subscribers:
            self._subscribers.append(callback)

    def get_all(self) -> List[SecurityEvent]:
        return list(self._events)

    def clear(self) -> None:
        self._events.clear()

    def to_dict_list(self) -> List[Dict[str, Any]]:
        return [asdict(event) for event in self._events]


def create_event(
    source_name: str,
    trust_level: TrustLevel,
    action: str,
    target: str,
    intent: ActionIntent,
    policy_rule: str,
    verdict: PolicyVerdict,
    reason: str,
    explanation: str = "",
    details: Optional[Dict[str, Any]] = None,
) -> SecurityEvent:
    return SecurityEvent(
        event_id=str(uuid.uuid4()),
        timestamp=datetime.now(timezone.utc).isoformat(),
        source=source_name,
        trust_level=trust_level.name,
        action=action,
        target=target,
        intent=intent.name,
        policy_rule=policy_rule,
        verdict=verdict.name,
        reason=reason,
        explanation=explanation,
        details=details or {},
    )


event_store = EventStore()
