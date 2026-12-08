from __future__ import annotations

from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field


Verdict = Literal[
    "ALLOW",
    "REQUIRE_APPROVAL",
    "BLOCK_UNPINNED",
    "BLOCK_DRIFT",
    "BLOCK_POISONED_DESC",
    "BLOCK_POISONED_OUTPUT",
    "BLOCK_POLICY_VIOLATION",
]
GateStage = Literal["manifest", "authorization", "output", "execution"]


class ToolDefinition(BaseModel):
    model_config = ConfigDict(extra="allow")

    name: str = Field(min_length=1)
    description: str = ""
    inputSchema: dict[str, Any] = Field(default_factory=dict)
    outputSchema: dict[str, Any] = Field(default_factory=dict)
    annotations: dict[str, Any] = Field(default_factory=dict)


class GateDecision(BaseModel):
    verdict: Verdict
    stage: GateStage
    tool_name: str
    reason: str
    latency_ms: float = Field(ge=0)
    call_id: str
    session_id: str
    sanitized_output: str | None = None
    changed_fields: list[str] | None = None
    sanitized_meta: dict[str, Any] | None = None
    stripped_meta_keys: list[str] | None = None
    execution_status: Literal["EXECUTED", "WITHHELD", "FAILED"] | None = None
    timestamp: str
