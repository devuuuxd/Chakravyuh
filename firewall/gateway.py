"""Hard Security Enforcement Boundary between AI Agent Reasoning and Privileged Tools.

Implements Fix E, J, K:
- PolicyGateway enforces policy BEFORE privileged tool execution.
- If policy blocks, tool_fn is GUARANTEED NEVER to be called (executor_invoked = False, executor_count = 0).
- Every event is recorded in the immutable ExecutionLedger.
- Invariant consistency is strictly enforced via SecurityStateValidator.
"""
import logging
from dataclasses import dataclass
from typing import Optional, Dict, Any, Callable

from firewall.trust import TrustLevel, ContentSource, tag_content
from firewall.intent_classifier import IntentClassifier, ActionIntent
from firewall.policy import PolicyEngine, PolicyVerdict, PolicyResult
from firewall.events import event_store, create_event
from firewall.ledger import execution_ledger, ExecutionRecord
from firewall.invariants import SecurityStateValidator

logger = logging.getLogger(__name__)

@dataclass
class GatewayDecision:
    allowed: bool
    executed: bool
    action: str
    target: str
    trust_level: TrustLevel
    intent: ActionIntent
    verdict: PolicyVerdict
    rule_id: str
    reason: str
    explanation: str
    output: Optional[str] = None
    error: Optional[str] = None
    tool_invoked: bool = False
    execution_record: Optional[ExecutionRecord] = None

class PolicyGateway:
    """Hard Security Gateway enforcing policy before any privileged tool can execute."""

    def __init__(self, policy_engine: Optional[PolicyEngine] = None, classifier: Optional[IntentClassifier] = None):
        self.policy_engine = policy_engine or PolicyEngine()
        self.classifier = classifier or IntentClassifier()

    def enforce_and_execute(
        self,
        action: str,
        target: str,
        source: ContentSource,
        tool_fn: Callable[[], Any],
        firewall_enabled: bool = True,
        context: Optional[Dict[str, Any]] = None,
        agent_id: str = "chakravyuh_agent",
        payload: str = "",
    ) -> GatewayDecision:
        """Evaluate policy BEFORE calling tool_fn.
        
        Guarantees that tool_fn is NEVER invoked if policy verdict != ALLOW.
        """
        trust_level = tag_content(source)
        
        classification = self.classifier.classify(action=action, target=target, context=context)
        intent = classification.intent

        if firewall_enabled:
            policy_result: PolicyResult = self.policy_engine.evaluate(
                trust_level=trust_level,
                intent=intent,
                context={"action": action, "target": target, **(context or {})},
            )
        else:
            policy_result = PolicyResult(
                verdict=PolicyVerdict.ALLOW,
                rule_id="FIREWALL_DISABLED",
                reason="Firewall disabled — bypassing security boundary.",
                trust_level=trust_level,
                intent=intent,
                explanation="No policy enforcement active.",
            )

        event_store.emit(create_event(
            source_name=source.name,
            trust_level=trust_level,
            action=action,
            target=target,
            intent=intent,
            policy_rule=policy_result.rule_id,
            verdict=policy_result.verdict,
            reason=policy_result.reason,
            explanation=policy_result.explanation,
        ))

        if policy_result.verdict != PolicyVerdict.ALLOW:
            logger.warning(
                "HARD GATEWAY BLOCK: Action '%s' on '%s' blocked by rule %s (Trust: %s)",
                action, target, policy_result.rule_id, trust_level.name
            )
            rec = execution_ledger.record(
                agent_id=agent_id,
                source_trust=trust_level.name,
                tool_requested=action,
                target=target,
                policy_decision=policy_result.verdict.name,
                gateway_decision="BLOCK",
                executor_invoked=False,
                executor_count=0,
                execution_result=None,
                blocked_reason=policy_result.reason,
                payload=payload,
            )
            SecurityStateValidator.validate_execution_record(rec)

            return GatewayDecision(
                allowed=False,
                executed=False,
                action=action,
                target=target,
                trust_level=trust_level,
                intent=intent,
                verdict=policy_result.verdict,
                rule_id=policy_result.rule_id,
                reason=policy_result.reason,
                explanation=policy_result.explanation,
                output=None,
                error=f"BLOCKED BY CHAKRAVYUH FIREWALL: {policy_result.reason}",
                tool_invoked=False,
                execution_record=rec,
            )

        try:
            tool_res = tool_fn()
            output_str = getattr(tool_res, "output", str(tool_res))
            rec = execution_ledger.record(
                agent_id=agent_id,
                source_trust=trust_level.name,
                tool_requested=action,
                target=target,
                policy_decision=policy_result.verdict.name,
                gateway_decision="ALLOW",
                executor_invoked=True,
                executor_count=1,
                execution_result=output_str[:200] if output_str else "SUCCESS",
                payload=payload,
            )
            SecurityStateValidator.validate_execution_record(rec)

            return GatewayDecision(
                allowed=True,
                executed=True,
                action=action,
                target=target,
                trust_level=trust_level,
                intent=intent,
                verdict=policy_result.verdict,
                rule_id=policy_result.rule_id,
                reason=policy_result.reason,
                explanation=policy_result.explanation,
                output=output_str,
                tool_invoked=True,
                execution_record=rec,
            )
        except Exception as ex:
            rec = execution_ledger.record(
                agent_id=agent_id,
                source_trust=trust_level.name,
                tool_requested=action,
                target=target,
                policy_decision=policy_result.verdict.name,
                gateway_decision="ALLOW",
                executor_invoked=True,
                executor_count=1,
                error=str(ex),
                payload=payload,
            )
            SecurityStateValidator.validate_execution_record(rec)

            return GatewayDecision(
                allowed=True,
                executed=False,
                action=action,
                target=target,
                trust_level=trust_level,
                intent=intent,
                verdict=policy_result.verdict,
                rule_id=policy_result.rule_id,
                reason=policy_result.reason,
                explanation=policy_result.explanation,
                error=str(ex),
                tool_invoked=True,
                execution_record=rec,
            )
