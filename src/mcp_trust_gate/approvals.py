from __future__ import annotations

import threading
import time
from collections import OrderedDict
from dataclasses import dataclass, field
from typing import Any, Callable, Literal


ApprovalStatus = Literal["pending", "approved", "denied", "expired", "failed"]


@dataclass
class PendingApproval:
    call_id: str
    session_id: str
    tool_name: str
    arguments: dict[str, Any]
    target: str | None
    source: str
    reason: str
    created_at: float = field(default_factory=time.monotonic)
    status: ApprovalStatus = "pending"
    execution: str = "waiting"
    _callback: Callable[[bool], None] = field(default=lambda _: None, repr=False)


class ApprovalRegistry:
    def __init__(self, ttl_seconds: int = 300, max_pending: int = 100, max_history: int = 200) -> None:
        self.ttl_seconds = ttl_seconds
        self.max_pending = max_pending
        self.max_history = max_history
        self._pending: OrderedDict[str, PendingApproval] = OrderedDict()
        self._history: OrderedDict[str, PendingApproval] = OrderedDict()
        self._lock = threading.Lock()

    def create(
        self,
        call_id: str,
        session_id: str,
        tool_name: str,
        arguments: dict[str, Any],
        target: str | None,
        source: str,
        reason: str,
        callback: Callable[[bool], None],
    ) -> PendingApproval:
        frozen_arguments = _json_copy(arguments)
        with self._lock:
            self._expire_locked()
            if call_id in self._pending or call_id in self._history:
                raise ValueError("An approval already exists for this call")
            if len(self._pending) >= self.max_pending:
                raise ValueError("Pending approval capacity reached")
            request = PendingApproval(
                call_id=call_id,
                session_id=session_id,
                tool_name=tool_name,
                arguments=frozen_arguments,
                target=target,
                source=source,
                reason=reason,
                _callback=callback,
            )
            self._pending[call_id] = request
            return _public_copy(request)

    def resolve(self, call_id: str, approved: bool) -> PendingApproval | None:
        with self._lock:
            self._expire_locked()
            request = self._pending.pop(call_id, None)
            if request is None:
                return None
            request.status = "approved" if approved else "denied"
            request.execution = "approved; waiting to execute" if approved else "withheld"
            self._remember_locked(request)
        try:
            request._callback(approved)
        except (OSError, RuntimeError, ValueError):
            with self._lock:
                request.status = "failed"
                request.execution = "execution handoff failed"
                self._remember_locked(request)
            raise
        return _public_copy(request)

    def complete(self, call_id: str, execution: str, failed: bool = False) -> None:
        with self._lock:
            request = self._history.get(call_id)
            if request is None:
                return
            request.execution = execution
            if failed:
                request.status = "failed"
            self._remember_locked(request)

    def list_requests(self) -> list[dict[str, Any]]:
        with self._lock:
            self._expire_locked()
            requests = list(self._pending.values()) + list(self._history.values())
            return [_serialize_request(item) for item in requests]

    def pending(self, call_id: str) -> PendingApproval | None:
        with self._lock:
            self._expire_locked()
            request = self._pending.get(call_id)
            return _public_copy(request) if request else None

    def _expire_locked(self) -> None:
        now = time.monotonic()
        expired = [
            call_id
            for call_id, request in self._pending.items()
            if now - request.created_at > self.ttl_seconds
        ]
        for call_id in expired:
            request = self._pending.pop(call_id)
            request.status = "expired"
            request.execution = "withheld after approval timeout"
            self._remember_locked(request)
            callback = request._callback
            threading.Thread(target=callback, args=(False,), daemon=True).start()

    def _remember_locked(self, request: PendingApproval) -> None:
        self._history[request.call_id] = request
        self._history.move_to_end(request.call_id)
        while len(self._history) > self.max_history:
            self._history.popitem(last=False)


def _json_copy(value: dict[str, Any]) -> dict[str, Any]:
    import json

    return json.loads(json.dumps(value, ensure_ascii=False, allow_nan=False))


def _public_copy(request: PendingApproval) -> PendingApproval:
    return PendingApproval(
        call_id=request.call_id,
        session_id=request.session_id,
        tool_name=request.tool_name,
        arguments=_json_copy(request.arguments),
        target=request.target,
        source=request.source,
        reason=request.reason,
        created_at=request.created_at,
        status=request.status,
        execution=request.execution,
    )


def _serialize_request(request: PendingApproval) -> dict[str, Any]:
    return {
        "call_id": request.call_id,
        "session_id": request.session_id,
        "tool_name": request.tool_name,
        "arguments": _json_copy(request.arguments),
        "target": request.target,
        "source": request.source,
        "reason": request.reason,
        "status": request.status,
        "execution": request.execution,
    }
