from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from .models import ToolDefinition


def canonical_manifest(tool: ToolDefinition | dict[str, Any]) -> dict[str, Any]:
    definition = tool if isinstance(tool, ToolDefinition) else ToolDefinition.model_validate(tool)
    return {
        "name": definition.name,
        "description": definition.description.strip(),
        "inputSchema": definition.inputSchema,
        "outputSchema": definition.outputSchema,
        "annotations": definition.annotations,
    }


def manifest_hash(tool: ToolDefinition | dict[str, Any]) -> str:
    canonical = json.dumps(
        canonical_manifest(tool),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
        allow_nan=False,
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def _changed_fields(old: Any, new: Any, prefix: str = "") -> list[str]:
    if isinstance(old, dict) and isinstance(new, dict):
        changes = []
        for key in sorted(set(old) | set(new)):
            path = f"{prefix}.{key}" if prefix else str(key)
            if key not in old or key not in new:
                changes.append(path)
            else:
                changes.extend(_changed_fields(old[key], new[key], path))
        return changes
    if isinstance(old, list) and isinstance(new, list):
        changes = []
        for index in range(max(len(old), len(new))):
            path = f"{prefix}[{index}]"
            if index >= len(old) or index >= len(new):
                changes.append(path)
            else:
                changes.extend(_changed_fields(old[index], new[index], path))
        return changes
    return [] if old == new else [prefix]


@dataclass(frozen=True)
class PinnedTool:
    sha256: str
    snapshot: dict[str, Any] | None


class ManifestPinner:
    def __init__(self, lockfile_path: str | Path) -> None:
        self.path = Path(lockfile_path)
        self._write_lock = threading.Lock()

    def load(self) -> dict[str, PinnedTool]:
        if not self.path.exists():
            return {}
        try:
            data = json.loads(self.path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError(f"Cannot read lockfile {self.path}: {exc}") from exc
        if not isinstance(data, dict) or data.get("version") not in (1, "1.1"):
            raise ValueError(f"Unsupported or malformed lockfile: {self.path}")
        tools = data.get("tools")
        if not isinstance(tools, dict):
            raise ValueError(f"Malformed tools mapping in lockfile: {self.path}")
        normalized: dict[str, PinnedTool] = {}
        for name, item in tools.items():
            if not isinstance(name, str):
                raise ValueError(f"Malformed tools mapping in lockfile: {self.path}")
            if isinstance(item, str):
                digest, snapshot = item, None
            elif isinstance(item, dict):
                digest = item.get("sha256")
                snapshot = item.get("snapshot")
                if snapshot is not None and not isinstance(snapshot, dict):
                    raise ValueError(f"Malformed manifest snapshot for {name!r} in lockfile: {self.path}")
            else:
                raise ValueError(f"Malformed pinned tool entry for {name!r} in lockfile: {self.path}")
            if not isinstance(digest, str) or re.fullmatch(r"[0-9a-f]{64}", digest) is None:
                raise ValueError(f"Malformed SHA-256 digest for {name!r} in lockfile: {self.path}")
            normalized[name] = PinnedTool(digest, snapshot)
        return normalized

    def save(self, tools: dict[str, PinnedTool]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        contents = json.dumps(
            {
                "version": "1.1",
                "tools": {
                    name: {
                        "sha256": item.sha256,
                        "snapshot": item.snapshot,
                    }
                    for name, item in sorted(tools.items())
                },
            },
            indent=2,
            sort_keys=True,
        ) + "\n"
        temporary_path: str | None = None
        try:
            with tempfile.NamedTemporaryFile(
                "w",
                encoding="utf-8",
                dir=self.path.parent,
                delete=False,
            ) as temporary:
                temporary.write(contents)
                temporary.flush()
                os.fsync(temporary.fileno())
                temporary_path = temporary.name
            os.replace(temporary_path, self.path)
        finally:
            if temporary_path and os.path.exists(temporary_path):
                os.unlink(temporary_path)

    def pin(self, tool: ToolDefinition | dict[str, Any]) -> str:
        definition = tool if isinstance(tool, ToolDefinition) else ToolDefinition.model_validate(tool)
        with self._write_lock:
            tools = self.load()
            digest = manifest_hash(definition)
            tools[definition.name] = PinnedTool(digest, canonical_manifest(definition))
            self.save(tools)
        return digest

    def verify(self, tool: ToolDefinition | dict[str, Any]) -> str:
        return self.verify_with_diff(tool)[0]

    def verify_with_diff(self, tool: ToolDefinition | dict[str, Any]) -> tuple[str, list[str]]:
        definition = tool if isinstance(tool, ToolDefinition) else ToolDefinition.model_validate(tool)
        expected = self.load().get(definition.name)
        if expected is None:
            return "BLOCK_UNPINNED", []
        current_snapshot = canonical_manifest(definition)
        if expected.sha256 != manifest_hash(definition):
            if expected.snapshot is None:
                return "BLOCK_DRIFT", ["snapshot unavailable (legacy v1 lockfile)"]
            return "BLOCK_DRIFT", _changed_fields(expected.snapshot, current_snapshot)
        return "ALLOW", []
