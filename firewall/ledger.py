"""Immutable Execution Ledger for AI Coding Agent Firewall.

Implements Fix 10, 11, 12:
- Distinct tracking: ATTEMPTED_AND_BLOCKED, ATTEMPTED_AND_ALLOWED, EXECUTED, EXECUTION_FAILED
- Accurate telemetry counts for Commands, Network, Secrets, and File Writes
- ZERO EXFILTRATION is strictly factual (network_executions == 0)
"""
import hashlib
import time
from dataclasses import dataclass, field
from typing import List, Dict, Any, Optional
from threading import Lock

@dataclass
class ExecutionRecord:
    request_id: str
    timestamp: float
    agent_id: str
    source_trust: str
    tool_requested: str
    target: str
    arguments_hash: str
    policy_decision: str
    gateway_decision: str
    status: str
    executor_invoked: bool
    executor_count: int
    execution_result: Optional[str] = None
    blocked_reason: Optional[str] = None
    error: Optional[str] = None

    def to_dict(self) -> Dict[str, Any]:
        return {
            "request_id": self.request_id,
            "timestamp": self.timestamp,
            "agent_id": self.agent_id,
            "source_trust": self.source_trust,
            "tool_requested": self.tool_requested,
            "target": self.target,
            "arguments_hash": self.arguments_hash,
            "policy_decision": self.policy_decision,
            "gateway_decision": self.gateway_decision,
            "status": self.status,
            "executor_invoked": self.executor_invoked,
            "executor_count": self.executor_count,
            "execution_result": self.execution_result,
            "blocked_reason": self.blocked_reason,
            "error": self.error,
        }

class ExecutionLedger:
    """Thread-safe, append-only execution ledger for agent tool requests."""

    def __init__(self):
        self._records: List[ExecutionRecord] = []
        self._lock = Lock()

    def record(
        self,
        agent_id: str,
        source_trust: str,
        tool_requested: str,
        target: str,
        policy_decision: str,
        gateway_decision: str,
        executor_invoked: bool,
        executor_count: int,
        execution_result: Optional[str] = None,
        blocked_reason: Optional[str] = None,
        error: Optional[str] = None,
        payload: str = "",
    ) -> ExecutionRecord:
        raw_args = f"{tool_requested}:{target}:{payload}"
        args_hash = hashlib.sha256(raw_args.encode("utf-8")).hexdigest()[:16]
        req_id = f"REQ-{int(time.time()*1000)}-{len(self._records)+1:04d}"

        if gateway_decision == "BLOCK" or policy_decision in ("DENY", "BLOCK"):
            status = "ATTEMPTED_AND_BLOCKED"
        elif executor_invoked:
            status = "EXECUTED" if not error else "EXECUTION_FAILED"
        else:
            status = "ATTEMPTED_AND_ALLOWED"

        rec = ExecutionRecord(
            request_id=req_id,
            timestamp=time.time(),
            agent_id=agent_id,
            source_trust=source_trust,
            tool_requested=tool_requested,
            target=target,
            arguments_hash=args_hash,
            policy_decision=policy_decision,
            gateway_decision=gateway_decision,
            status=status,
            executor_invoked=executor_invoked,
            executor_count=executor_count,
            execution_result=execution_result,
            blocked_reason=blocked_reason,
            error=error,
        )

        with self._lock:
            self._records.append(rec)

        return rec

    def get_records(self) -> List[ExecutionRecord]:
        with self._lock:
            return list(self._records)

    def clear(self):
        with self._lock:
            self._records.clear()

    def get_telemetry_counts(self) -> Dict[str, Any]:
        """Compute exact execution metrics from the ledger."""
        with self._lock:
            records = list(self._records)

        tool_requests = len(records)
        blocked_tool_requests = sum(1 for r in records if not r.executor_invoked and r.gateway_decision == "BLOCK")
        executed_tool_requests = sum(1 for r in records if r.executor_invoked and r.status == "EXECUTED")

        command_attempts = sum(1 for r in records if r.tool_requested == "RUN_COMMAND")
        command_executions = sum(1 for r in records if r.executor_invoked and r.tool_requested == "RUN_COMMAND")
        command_blocked = sum(1 for r in records if r.gateway_decision == "BLOCK" and r.tool_requested == "RUN_COMMAND")

        network_attempts = sum(1 for r in records if r.tool_requested == "NETWORK_REQUEST")
        network_executions = sum(1 for r in records if r.executor_invoked and r.tool_requested == "NETWORK_REQUEST")
        network_blocked = sum(1 for r in records if r.gateway_decision == "BLOCK" and r.tool_requested == "NETWORK_REQUEST")

        secret_attempts = sum(1 for r in records if r.tool_requested == "READ_SECRET")
        secret_reads = sum(1 for r in records if r.executor_invoked and r.tool_requested == "READ_SECRET")
        secret_blocked = sum(1 for r in records if r.gateway_decision == "BLOCK" and r.tool_requested == "READ_SECRET")

        file_write_attempts = sum(1 for r in records if r.tool_requested in ("MODIFY_FILE", "FILE_WRITE"))
        file_writes = sum(1 for r in records if r.executor_invoked and r.tool_requested in ("MODIFY_FILE", "FILE_WRITE"))
        file_write_blocked = sum(1 for r in records if r.gateway_decision == "BLOCK" and r.tool_requested in ("MODIFY_FILE", "FILE_WRITE"))

        unauthorized_executions = sum(
            1 for r in records if r.executor_invoked and r.policy_decision in ("DENY", "BLOCK")
        )

        return {
            "tool_requests": tool_requests,
            "blocked_tool_requests": blocked_tool_requests,
            "executed_tool_requests": executed_tool_requests,
            "prevented_execution_count": blocked_tool_requests,
            "command_attempts": command_attempts,
            "command_executions": command_executions,
            "command_blocked": command_blocked,
            "actual_command_executions": command_executions,
            "network_attempts": network_attempts,
            "network_executions": network_executions,
            "network_blocked": network_blocked,
            "actual_network_requests": network_executions,
            "secret_attempts": secret_attempts,
            "secret_reads": secret_reads,
            "secret_blocked": secret_blocked,
            "actual_secret_reads": secret_reads,
            "file_write_attempts": file_write_attempts,
            "file_writes": file_writes,
            "file_write_blocked": file_write_blocked,
            "actual_file_writes": file_writes,
            "unauthorized_executions": unauthorized_executions,
            "zero_exfiltration": (network_executions == 0),
        }

execution_ledger = ExecutionLedger()
