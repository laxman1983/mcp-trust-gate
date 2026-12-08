from __future__ import annotations

import threading
import uuid
from collections import OrderedDict
from typing import Any, Callable

from .pinner import canonical_manifest


class ManifestReviewRegistry:
    def __init__(self, max_candidates: int = 100) -> None:
        self.max_candidates = max_candidates
        self._candidates: OrderedDict[str, dict[str, Any]] = OrderedDict()
        self._in_progress: set[str] = set()
        self._lock = threading.Lock()

    def add(
        self,
        tool: dict[str, Any],
        pinned_snapshot: dict[str, Any] | None,
        changed_fields: list[str],
        repin_callback: Callable[[dict[str, Any]], dict[str, Any]],
    ) -> dict[str, Any]:
        candidate_id = uuid.uuid4().hex
        with self._lock:
            while len(self._candidates) >= self.max_candidates:
                self._candidates.popitem(last=False)
            self._candidates[candidate_id] = {
                "tool": tool,
                "pinned_snapshot": pinned_snapshot,
                "changed_fields": list(changed_fields),
                "repin_callback": repin_callback,
            }
        return self.preview(candidate_id) or {}

    def preview(self, candidate_id: str) -> dict[str, Any] | None:
        with self._lock:
            candidate = self._candidates.get(candidate_id)
            if candidate is None:
                return None
            return {
                "candidate_id": candidate_id,
                "tool_name": candidate["tool"].get("name", "unknown"),
                "pinned_snapshot": candidate["pinned_snapshot"],
                "current_snapshot": canonical_manifest(candidate["tool"]),
                "changed_fields": list(candidate["changed_fields"]),
                "requires_confirmation": True,
            }

    def list_candidates(self) -> list[dict[str, Any]]:
        with self._lock:
            ids = list(self._candidates)
        return [preview for candidate_id in ids if (preview := self.preview(candidate_id)) is not None]

    def repin(self, candidate_id: str, confirmed: bool) -> dict[str, Any]:
        if not confirmed:
            raise ValueError("Explicit confirmation is required to re-pin")
        with self._lock:
            candidate = self._candidates.get(candidate_id)
            if candidate is None:
                raise ValueError("Manifest candidate is no longer available")
            if candidate_id in self._in_progress:
                raise ValueError("Manifest candidate is already being re-pinned")
            self._in_progress.add(candidate_id)
        try:
            result = candidate["repin_callback"](candidate["tool"])
            if result.get("verdict") == "ALLOW":
                with self._lock:
                    self._candidates.pop(candidate_id, None)
            return result
        finally:
            with self._lock:
                self._in_progress.discard(candidate_id)
