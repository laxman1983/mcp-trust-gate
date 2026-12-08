from __future__ import annotations

import json
import queue
import subprocess
import threading
import uuid
from dataclasses import dataclass
from typing import Any, BinaryIO

from .approvals import ApprovalRegistry
from .gate import TrustGate
from .manifest_review import ManifestReviewRegistry


@dataclass
class _InflightCall:
    request_id: Any
    tool_name: str
    call_id: str
    session_id: str


class MCPJsonRpcProxy:
    def __init__(
        self,
        gate: TrustGate,
        upstream: subprocess.Popen[bytes],
        approvals: ApprovalRegistry,
        manifest_reviews: ManifestReviewRegistry,
        session_id: str | None = None,
    ) -> None:
        if upstream.stdin is None or upstream.stdout is None:
            raise ValueError("Upstream MCP process must have stdin and stdout pipes")
        self.gate = gate
        self.upstream = upstream
        self.approvals = approvals
        self.manifest_reviews = manifest_reviews
        self.session_id = session_id or uuid.uuid4().hex
        self._events: queue.Queue[tuple[str, bytes | None]] = queue.Queue()
        self._write_lock = threading.Lock()
        self._tools: dict[str, dict[str, Any]] = {}
        self._list_request_ids: set[str] = set()
        self._inflight: dict[str, _InflightCall] = {}
        self._pending_requests: dict[str, dict[str, Any]] = {}
        self._pending_request_ids: dict[str, str] = {}

    def run(self, client_input: BinaryIO, client_output: BinaryIO) -> int:
        if self.upstream.stdin is None or self.upstream.stdout is None:
            raise ValueError("Upstream MCP process pipes are closed")
        threads = [
            threading.Thread(target=self._read_lines, args=("client", client_input), daemon=True),
            threading.Thread(target=self._read_lines, args=("server", self.upstream.stdout), daemon=True),
        ]
        for thread in threads:
            thread.start()

        client_open = True
        try:
            while client_open:
                try:
                    source, line = self._events.get(timeout=0.1)
                except queue.Empty:
                    if self.upstream.poll() is not None:
                        break
                    continue
                if source == "approval":
                    if line is not None:
                        call_id, approved = json.loads(line.decode("utf-8"))
                        self._continue_approved_call(call_id, approved, client_output)
                    continue
                if line is None:
                    if source == "client":
                        client_open = False
                    else:
                        break
                    continue
                if source == "client":
                    self._handle_client_line(line, client_output)
                else:
                    self._handle_server_line(line, client_output)
        finally:
            try:
                self.upstream.stdin.close()
            except OSError:
                pass
            if self.upstream.poll() is None:
                try:
                    self.upstream.wait(timeout=2)
                except subprocess.TimeoutExpired:
                    self.upstream.terminate()
                    try:
                        self.upstream.wait(timeout=2)
                    except subprocess.TimeoutExpired:
                        self.upstream.kill()
                        self.upstream.wait()
        return self.upstream.returncode or 0

    def _read_lines(self, source: str, stream: BinaryIO) -> None:
        for line in iter(stream.readline, b""):
            self._events.put((source, line))
        self._events.put((source, None))

    def _handle_client_line(self, line: bytes, client_output: BinaryIO) -> None:
        try:
            message = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._write_client(client_output, _rpc_error(None, -32700, "Parse error"))
            return
        if not isinstance(message, dict):
            self._write_client(client_output, _rpc_error(None, -32600, "Invalid Request"))
            return
        method = message.get("method")
        if not isinstance(method, str):
            self._write_upstream(line)
            return
        if method == "tools/list":
            request_id = message.get("id")
            if request_id is None:
                self._write_client(client_output, _rpc_error(None, -32600, "tools/list requires a request id"))
                return
            key = _id_key(request_id)
            if self._request_id_in_use(key):
                self._write_client(client_output, _rpc_error(request_id, -32600, "Duplicate in-flight request id"))
                return
            self._list_request_ids.add(key)
            self._write_upstream(line)
            return
        if method != "tools/call":
            self._write_upstream(line)
            return
        self._handle_tool_call(message, client_output)

    def _handle_tool_call(self, message: dict[str, Any], client_output: BinaryIO) -> None:
        request_id = message.get("id")
        if request_id is None:
            self._write_client(client_output, _rpc_error(None, -32600, "tools/call requires a request id"))
            return
        key = _id_key(request_id)
        if self._request_id_in_use(key):
            self._write_client(client_output, _rpc_error(request_id, -32600, "Duplicate in-flight request id"))
            return
        params = message.get("params")
        if not isinstance(params, dict):
            self._write_client(client_output, _rpc_error(request_id, -32602, "Invalid tools/call params"))
            return
        tool_name = params.get("name")
        arguments = params.get("arguments", {})
        if not isinstance(tool_name, str) or not isinstance(arguments, dict):
            self._write_client(client_output, _rpc_error(request_id, -32602, "Invalid tool name or arguments"))
            return
        tool = self._tools.get(tool_name)
        if tool is None:
            self._write_client(client_output, _rpc_error(request_id, -32001, "Tool is not pinned or unavailable"))
            return
        call_id = uuid.uuid4().hex
        decision = self.gate.authorize_tool_call(
            tool,
            arguments,
            session_id=self.session_id,
            call_id=call_id,
            meta=params.get("_meta"),
        )
        if decision.verdict not in {"ALLOW", "REQUIRE_APPROVAL"}:
            self.gate.record_execution_result(
                tool_name, self.session_id, call_id, "WITHHELD", decision.reason
            )
            self._write_client(client_output, _rpc_error(request_id, -32003, decision.reason))
            return
        try:
            sanitized_request = _json_copy(message)
        except (TypeError, ValueError):
            self.gate.record_execution_result(
                tool_name, self.session_id, call_id, "WITHHELD", "request is not valid canonical JSON"
            )
            self._write_client(client_output, _rpc_error(request_id, -32602, "Request is not valid JSON"))
            return
        sanitized_params = sanitized_request["params"]
        if "_meta" in sanitized_params:
            if decision.sanitized_meta:
                sanitized_params["_meta"] = decision.sanitized_meta
            else:
                sanitized_params.pop("_meta", None)
        if decision.verdict == "REQUIRE_APPROVAL":
            self._pending_requests[call_id] = sanitized_request
            self._pending_request_ids[_id_key(request_id)] = call_id
            try:
                self.approvals.create(
                    call_id=call_id,
                    session_id=self.session_id,
                    tool_name=tool_name,
                    arguments=arguments,
                    target=_find_target(arguments),
                    source="stdio MCP proxy",
                    reason=decision.reason,
                    callback=lambda approved: self._events.put(
                        ("approval", json.dumps([call_id, approved]).encode("utf-8"))
                    ),
                )
            except ValueError as exc:
                self._pending_requests.pop(call_id, None)
                self._pending_request_ids.pop(_id_key(request_id), None)
                self.gate.record_execution_result(
                    tool_name, self.session_id, call_id, "WITHHELD", "approval queue unavailable"
                )
                self._write_client(client_output, _rpc_error(request_id, -32003, str(exc)))
            return
        self._forward_call(sanitized_request, tool_name, call_id, client_output)

    def _continue_approved_call(
        self,
        call_id: str,
        approved: bool,
        client_output: BinaryIO,
    ) -> None:
        request = self._pending_requests.pop(call_id, None)
        if request is None:
            return
        request_id = request.get("id")
        self._pending_request_ids.pop(_id_key(request_id), None)
        tool_name = request.get("params", {}).get("name", "unknown")
        if not approved:
            self.gate.record_execution_result(
                tool_name, self.session_id, call_id, "WITHHELD", "human approver denied call"
            )
            self.approvals.complete(call_id, "withheld")
            self._write_client(client_output, _rpc_error(request_id, -32003, "Call denied by human approver"))
            return
        self._forward_call(request, tool_name, call_id, client_output)

    def _forward_call(
        self,
        request: dict[str, Any],
        tool_name: str,
        call_id: str,
        client_output: BinaryIO,
    ) -> None:
        request_id = request.get("id")
        key = _id_key(request_id)
        if key in self._inflight:
            self.gate.record_execution_result(
                tool_name, self.session_id, call_id, "WITHHELD", "duplicate in-flight JSON-RPC request id"
            )
            self._write_client(
                client_output,
                _rpc_error(request_id, -32600, "Duplicate in-flight request id"),
            )
            return
        self._inflight[key] = _InflightCall(request_id, tool_name, call_id, self.session_id)
        self._write_upstream(_json_line(request))

    def _request_id_in_use(self, key: str) -> bool:
        return (
            key in self._list_request_ids
            or key in self._inflight
            or key in self._pending_request_ids
        )

    def _handle_server_line(self, line: bytes, client_output: BinaryIO) -> None:
        try:
            message = json.loads(line)
        except (json.JSONDecodeError, UnicodeDecodeError):
            self._write_client(client_output, _rpc_error(None, -32700, "Upstream sent invalid JSON"))
            return
        if not isinstance(message, dict):
            self._write_client(client_output, _rpc_error(None, -32600, "Upstream sent invalid response"))
            return
        request_id = message.get("id")
        if request_id is None:
            self._write_client(client_output, _json_line(message))
            return
        key = _id_key(request_id)
        if key in self._list_request_ids:
            self._list_request_ids.discard(key)
            self._filter_tools_list(message)
            self._write_client(client_output, _json_line(message))
            return
        call = self._inflight.pop(key, None)
        if call is None:
            self._write_client(client_output, line if line.endswith(b"\n") else line + b"\n")
            return
        if "result" in message:
            output_decision = self.gate.inspect_tool_output(
                call.tool_name,
                message["result"],
                session_id=call.session_id,
                call_id=call.call_id,
            )
            self.gate.record_tool_execution(call.tool_name, call.session_id, call.call_id)
            self.gate.record_execution_result(
                call.tool_name,
                call.session_id,
                call.call_id,
                "EXECUTED",
                "upstream MCP tool returned a result",
            )
            self.approvals.complete(call.call_id, "executed")
            if output_decision.verdict == "BLOCK_POISONED_OUTPUT":
                message.pop("error", None)
                message["result"] = {
                    "content": [{"type": "text", "text": output_decision.sanitized_output}],
                    "isError": True,
                }
        else:
            self.gate.record_execution_result(
                call.tool_name,
                call.session_id,
                call.call_id,
                "FAILED",
                "upstream MCP tool returned an error",
            )
            self.approvals.complete(call.call_id, "upstream error", failed=True)
        self._write_client(client_output, _json_line(message))

    def _filter_tools_list(self, message: dict[str, Any]) -> None:
        result = message.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("tools"), list):
            return
        accepted = []
        discovered: dict[str, dict[str, Any]] = {}
        for tool in result["tools"]:
            if not isinstance(tool, dict) or not isinstance(tool.get("name"), str):
                continue
            self._tools.pop(tool["name"], None)
            decision = self.gate.inspect_tool_manifest(tool, session_id=self.session_id)
            if decision.verdict == "ALLOW":
                accepted.append(tool)
                discovered[tool["name"]] = tool
                continue
            if decision.verdict == "BLOCK_UNPINNED" and self.gate.policy.auto_pin_clean_tools:
                pin_decision = self.gate.pin_tools([tool], session_id=self.session_id)[0]
                if pin_decision.verdict == "ALLOW":
                    accepted.append(tool)
                    discovered[tool["name"]] = tool
                continue
            if decision.verdict == "BLOCK_DRIFT":
                pinned = self.gate.pinner.load().get(tool["name"])
                self.manifest_reviews.add(
                    tool,
                    pinned.snapshot if pinned else None,
                    decision.changed_fields or [],
                    self._repin_tool,
                )
        self._tools.update(discovered)
        result["tools"] = accepted

    def _repin_tool(self, tool: dict[str, Any]) -> dict[str, Any]:
        decision = self.gate.pin_tools([tool], session_id=self.session_id)[0]
        if decision.verdict == "ALLOW":
            self._tools[tool["name"]] = _json_copy(tool)
        return decision.model_dump(mode="json", exclude={"sanitized_meta"})

    def _write_upstream(self, line: bytes) -> None:
        if self.upstream.stdin is None:
            raise RuntimeError("Upstream MCP stdin is closed")
        with self._write_lock:
            self.upstream.stdin.write(line if line.endswith(b"\n") else line + b"\n")
            self.upstream.stdin.flush()

    def _write_client(self, client_output: BinaryIO, line: bytes | dict[str, Any]) -> None:
        if isinstance(line, dict):
            line = _json_line(line)
        if not line.endswith(b"\n"):
            line += b"\n"
        client_output.write(line)
        client_output.flush()


def start_upstream(command: list[str]) -> subprocess.Popen[bytes]:
    if not command:
        raise ValueError("Provide the upstream MCP server command after --")
    return subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=None,
        shell=False,
        bufsize=0,
    )


def _id_key(request_id: Any) -> str:
    return json.dumps(request_id, sort_keys=True, separators=(",", ":"), allow_nan=False)


def _json_line(message: dict[str, Any]) -> bytes:
    return json.dumps(message, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8") + b"\n"


def _rpc_error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _json_copy(value: dict[str, Any]) -> dict[str, Any]:
    return json.loads(json.dumps(value, ensure_ascii=False, allow_nan=False))


def _find_target(value: Any) -> str | None:
    if isinstance(value, dict):
        for key in ("url", "path"):
            candidate = value.get(key)
            if isinstance(candidate, str):
                return candidate
        for child in value.values():
            target = _find_target(child)
            if target:
                return target
    elif isinstance(value, list):
        for child in value:
            target = _find_target(child)
            if target:
                return target
    return None
