from __future__ import annotations

import fnmatch
import hashlib
import json
import threading
import time
import uuid
from collections import Counter, OrderedDict, deque
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Literal

from pydantic import ValidationError

from .models import GateDecision, GateStage, ToolDefinition, Verdict
from .pinner import ManifestPinner
from .policy_engine import Policy, ToolPolicy, validate_arguments, validate_input_schema
from .scanner import InjectionScanner


ExecutionStatus = Literal["EXECUTED", "WITHHELD", "FAILED"]


@dataclass
class _SessionState:
    call_count: int = 0
    tool_calls: Counter[str] = field(default_factory=Counter)
    fingerprints: Counter[str] = field(default_factory=Counter)
    fingerprint_order: deque[str] = field(default_factory=deque)
    history: deque[tuple[str, str]] = field(default_factory=deque)


class TrustGate:
    def __init__(
        self,
        policy_path: str | Path = "policy.yaml",
        lockfile_path: str | Path = "tools.lock.json",
        audit_log_path: str | Path = "audit.jsonl",
    ) -> None:
        self.policy = Policy.from_yaml(policy_path)
        self.pinner = ManifestPinner(lockfile_path)
        self.audit_log_path = Path(audit_log_path)
        self.scanner = InjectionScanner(
            self.policy.blocked_phrases or None,
            self.policy.blocked_regexes or None,
        )
        self._sessions: OrderedDict[str, _SessionState] = OrderedDict()
        self._max_tracked_sessions = 1024
        self._counter_lock = threading.Lock()
        self._audit_lock = threading.Lock()

    def pin_tools(
        self,
        tools: list[ToolDefinition | dict[str, Any]],
        session_id: str = "default",
    ) -> list[GateDecision]:
        results = []
        for raw_tool in tools:
            started = time.perf_counter()
            call_id = uuid.uuid4().hex
            try:
                tool = raw_tool if isinstance(raw_tool, ToolDefinition) else ToolDefinition.model_validate(raw_tool)
            except ValidationError:
                results.append(self._decision(
                    "BLOCK_POLICY_VIOLATION",
                    "unknown",
                    "invalid tool definition",
                    started,
                    stage="manifest",
                    session_id=session_id,
                    call_id=call_id,
                ))
                continue
            poison_reason = self._description_violation(tool)
            if poison_reason:
                results.append(self._decision(
                    "BLOCK_POISONED_DESC",
                    tool.name,
                    poison_reason,
                    started,
                    stage="manifest",
                    session_id=session_id,
                    call_id=call_id,
                ))
                continue
            self.pinner.pin(tool)
            results.append(self._decision(
                "ALLOW",
                tool.name,
                "manifest pinned",
                started,
                stage="manifest",
                session_id=session_id,
                call_id=call_id,
            ))
        return results

    def inspect_tool_manifest(
        self,
        raw_tool: ToolDefinition | dict[str, Any],
        session_id: str = "default",
    ) -> GateDecision:
        started = time.perf_counter()
        call_id = uuid.uuid4().hex
        try:
            definition = raw_tool if isinstance(raw_tool, ToolDefinition) else ToolDefinition.model_validate(raw_tool)
        except ValidationError:
            return self._decision(
                "BLOCK_POLICY_VIOLATION",
                "unknown",
                "invalid tool definition",
                started,
                stage="manifest",
                session_id=session_id,
                call_id=call_id,
            )
        reason = self._description_violation(definition)
        if reason:
            return self._decision(
                "BLOCK_POISONED_DESC",
                definition.name,
                reason,
                started,
                stage="manifest",
                session_id=session_id,
                call_id=call_id,
            )
        try:
            verdict, changed_fields = self.pinner.verify_with_diff(definition)
        except (TypeError, ValueError):
            verdict, changed_fields = "BLOCK_POLICY_VIOLATION", []
        return self._decision(
            verdict,
            definition.name,
            "manifest inspection complete",
            started,
            changed_fields=changed_fields or None,
            stage="manifest",
            session_id=session_id,
            call_id=call_id,
        )

    def authorize_tool_call(
        self,
        tool: ToolDefinition | dict[str, Any],
        arguments: dict[str, Any],
        session_id: str = "default",
        call_id: str | None = None,
        meta: dict[str, Any] | None = None,
    ) -> GateDecision:
        started = time.perf_counter()
        call_id = call_id or uuid.uuid4().hex
        tool_name = "unknown"
        sanitized_meta: dict[str, Any] | None = None
        stripped_meta_keys: list[str] = []

        def decide(
            verdict: Verdict,
            reason: str,
            changed_fields: list[str] | None = None,
        ) -> GateDecision:
            return self._decision(
                verdict,
                tool_name,
                reason,
                started,
                changed_fields=changed_fields,
                stage="authorization",
                session_id=session_id,
                call_id=call_id,
                sanitized_meta=sanitized_meta,
                stripped_meta_keys=stripped_meta_keys or None,
            )

        try:
            definition = tool if isinstance(tool, ToolDefinition) else ToolDefinition.model_validate(tool)
        except ValidationError:
            return decide("BLOCK_POLICY_VIOLATION", "invalid tool definition")
        tool_name = definition.name

        description_error = self._description_violation(definition)
        if description_error:
            return decide("BLOCK_POISONED_DESC", description_error)

        try:
            manifest_status, changed_fields = self.pinner.verify_with_diff(definition)
        except (TypeError, ValueError):
            return decide("BLOCK_POLICY_VIOLATION", "manifest could not be verified")
        if manifest_status == "BLOCK_DRIFT":
            return decide("BLOCK_DRIFT", "manifest hash differs from pinned hash", changed_fields)
        if manifest_status == "BLOCK_UNPINNED" and self.policy.block_unpinned_tools:
            return decide("BLOCK_UNPINNED", "tool has no pinned manifest")

        if not isinstance(arguments, dict) or any(not isinstance(key, str) for key in arguments):
            return decide("BLOCK_POLICY_VIOLATION", "tool arguments must be an object with string keys")

        tool_policy = self.policy.tools.get(definition.name)
        if tool_policy is None and self.policy.fail_closed:
            return decide("BLOCK_POLICY_VIOLATION", "no policy configured for tool")
        if tool_policy is not None and not tool_policy.enabled:
            return decide("BLOCK_POLICY_VIOLATION", "tool is disabled by policy")

        if meta is not None:
            if not isinstance(meta, dict) or any(not isinstance(key, str) for key in meta):
                return decide("BLOCK_POLICY_VIOLATION", "tool _meta must be an object with string keys")
            allowed_meta = set(tool_policy.allowed_meta_keys) if tool_policy is not None else set()
            sanitized_meta = {key: value for key, value in meta.items() if key in allowed_meta}
            stripped_meta_keys = sorted(set(meta) - allowed_meta)
            if stripped_meta_keys and tool_policy is not None and not tool_policy.strip_untrusted_meta:
                return decide("BLOCK_POLICY_VIOLATION", "tool _meta contains untrusted keys")

        if tool_policy is not None:
            argument_error = validate_arguments(arguments, tool_policy, definition.inputSchema)
        else:
            argument_error = validate_input_schema(arguments, definition.inputSchema)
        if argument_error:
            return decide("BLOCK_POLICY_VIOLATION", argument_error)

        try:
            fingerprint = hashlib.sha256(
                json.dumps(
                    arguments,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False,
                    allow_nan=False,
                ).encode("utf-8")
            ).hexdigest()
        except (TypeError, ValueError):
            return decide("BLOCK_POLICY_VIOLATION", "tool arguments are not canonical JSON values")

        chain_requires_approval = False
        with self._counter_lock:
            session = self._get_session(session_id)
            if session is None:
                return decide("BLOCK_POLICY_VIOLATION", "session tracking capacity reached")
            session_count = session.call_count
            tool_count = session.tool_calls[definition.name]
            if (
                self.policy.max_calls_per_session is not None
                and session_count >= self.policy.max_calls_per_session
            ):
                return decide("BLOCK_POLICY_VIOLATION", "session call budget exhausted")
            if tool_policy is not None and tool_policy.max_calls is not None and tool_count >= tool_policy.max_calls:
                return decide("BLOCK_POLICY_VIOLATION", "tool call budget exhausted")

            fingerprint_key = f"{definition.name}:{fingerprint}"
            if session.fingerprints[fingerprint_key] >= self.policy.max_identical_calls_per_session:
                return decide("BLOCK_POLICY_VIOLATION", "identical tool call limit exhausted")

            recent_tools = [name for name, _ in session.history]
            for rule in self.policy.call_chain_rules:
                if (
                    any(_matches_tool_pattern(name, rule.after_tools) for name in recent_tools[-rule.window:])
                    and _matches_tool_pattern(definition.name, rule.before_tools)
                ):
                    if rule.action == "block":
                        return decide("BLOCK_POLICY_VIOLATION", "tool call blocked by session call-chain policy")
                    chain_requires_approval = True

            session.call_count += 1
            session.tool_calls[definition.name] += 1
            session.fingerprints[fingerprint_key] += 1
            session.fingerprint_order.append(fingerprint_key)
            while len(session.fingerprint_order) > self.policy.max_session_history:
                expired = session.fingerprint_order.popleft()
                session.fingerprints[expired] -= 1
                if session.fingerprints[expired] <= 0:
                    del session.fingerprints[expired]

        if chain_requires_approval or (tool_policy is not None and tool_policy.require_human_approval):
            reason = "call-chain policy requires human approval" if chain_requires_approval else "tool policy requires human approval"
            return decide("REQUIRE_APPROVAL", reason)
        return decide("ALLOW", "manifest and policy checks passed")

    def record_tool_execution(self, tool_name: str, session_id: str, call_id: str) -> None:
        with self._counter_lock:
            session = self._get_session(session_id)
            if session is None:
                return
            if not any(existing_call == call_id for _, existing_call in session.history):
                session.history.append((tool_name, call_id))

    def record_execution_result(
        self,
        tool_name: str,
        session_id: str,
        call_id: str,
        status: ExecutionStatus,
        reason: str,
    ) -> GateDecision:
        verdict: Verdict = "ALLOW" if status == "EXECUTED" else "BLOCK_POLICY_VIOLATION"
        return self._decision(
            verdict,
            tool_name,
            reason,
            time.perf_counter(),
            stage="execution",
            session_id=session_id,
            call_id=call_id,
            execution_status=status,
        )

    def inspect_tool_output(
        self,
        tool_name: str,
        output: Any,
        session_id: str = "default",
        call_id: str | None = None,
    ) -> GateDecision:
        started = time.perf_counter()
        call_id = call_id or uuid.uuid4().hex
        if not self.policy.scan_tool_outputs:
            return self._decision(
                "ALLOW",
                tool_name,
                "tool output scanning disabled",
                started,
                stage="output",
                session_id=session_id,
                call_id=call_id,
            )
        match = self.scanner.scan_value(output)
        if match:
            return self._decision(
                "BLOCK_POISONED_OUTPUT",
                tool_name,
                match,
                started,
                sanitized_output="[BLOCKED: potentially malicious tool output removed]",
                stage="output",
                session_id=session_id,
                call_id=call_id,
            )
        return self._decision(
            "ALLOW",
            tool_name,
            "tool output passed injection screening",
            started,
            stage="output",
            session_id=session_id,
            call_id=call_id,
        )

    def _get_session(self, session_id: str) -> _SessionState | None:
        session = self._sessions.get(session_id)
        if session is not None:
            self._sessions.move_to_end(session_id)
            return session
        if len(self._sessions) >= self._max_tracked_sessions:
            return None
        session = _SessionState(
            history=deque(maxlen=self.policy.max_session_history),
            fingerprint_order=deque(),
        )
        self._sessions[session_id] = session
        return session

    def _description_violation(self, tool: ToolDefinition) -> str | None:
        if len(tool.description) > self.policy.max_description_length:
            return "tool description exceeds max_description_length"
        return self.scanner.find_match(tool.description)

    def _decision(
        self,
        verdict: Verdict,
        tool_name: str,
        reason: str,
        started: float,
        sanitized_output: str | None = None,
        changed_fields: list[str] | None = None,
        stage: GateStage = "authorization",
        session_id: str = "default",
        call_id: str | None = None,
        sanitized_meta: dict[str, Any] | None = None,
        stripped_meta_keys: list[str] | None = None,
        execution_status: ExecutionStatus | None = None,
    ) -> GateDecision:
        decision = GateDecision(
            verdict=verdict,
            stage=stage,
            tool_name=tool_name,
            reason=reason,
            latency_ms=(time.perf_counter() - started) * 1000,
            call_id=call_id or uuid.uuid4().hex,
            session_id=session_id,
            sanitized_output=sanitized_output,
            changed_fields=changed_fields,
            sanitized_meta=sanitized_meta,
            stripped_meta_keys=stripped_meta_keys,
            execution_status=execution_status,
            timestamp=datetime.now(timezone.utc).isoformat(),
        )
        self._write_audit(decision)
        return decision

    def _write_audit(self, decision: GateDecision) -> None:
        self.audit_log_path.parent.mkdir(parents=True, exist_ok=True)
        record = decision.model_dump_json(exclude_none=True, exclude={"sanitized_meta"})
        with self._audit_lock:
            with self.audit_log_path.open("a", encoding="utf-8") as audit_file:
                audit_file.write(record + "\n")


def _matches_tool_pattern(tool_name: str, patterns: list[str]) -> bool:
    return any(fnmatch.fnmatchcase(tool_name, pattern) for pattern in patterns)
