from __future__ import annotations

import ipaddress
import json
from collections import Counter
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import threading
from typing import Any
from urllib.parse import urlparse

from .approvals import ApprovalRegistry
from .demo import DemoController


_MAX_AUDIT_BYTES = 1024 * 1024
_MAX_EVENTS = 200
_MAX_REQUEST_BYTES = 8192


def _read_events(audit_path: Path) -> list[dict[str, Any]]:
    try:
        with audit_path.open("rb") as audit_file:
            audit_file.seek(0, 2)
            size = audit_file.tell()
            audit_file.seek(max(0, size - _MAX_AUDIT_BYTES))
            raw = audit_file.read(_MAX_AUDIT_BYTES)
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise ValueError(f"Cannot read audit log {audit_path}: {exc}") from exc

    lines = raw.decode("utf-8", errors="replace").splitlines()
    if size > _MAX_AUDIT_BYTES and lines:
        lines = lines[1:]
    events = []
    for line in lines[-_MAX_EVENTS:]:
        try:
            event = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(event, dict) and isinstance(event.get("verdict"), str):
            events.append(event)
    return events


def dashboard_state(
    audit_path: str | Path,
    demo: DemoController | None = None,
    approvals: ApprovalRegistry | None = None,
) -> dict[str, Any]:
    events = _read_events(Path(audit_path))
    counts = Counter(event.get("verdict") for event in events)
    stages = [
        {
            "name": name,
            "events": sum(event.get("stage") == stage for event in events),
        }
        for name, stage in (
            ("Manifest & metadata gate", "manifest"),
            ("Pre-execution policy gate", "authorization"),
            ("Output screening gate", "output"),
            ("Execution gate", "execution"),
        )
    ]
    demo_state = demo.state() if demo else {}
    return {
        "stages": stages,
        "counts": dict(counts),
        "events": events,
        "approvals": approvals.list_requests() if approvals else [],
        "scenarios": demo_state.get("scenarios", []),
        "manifest_diffs": demo_state.get("manifest_diffs", []),
        "notice": "Demo scenarios use only the local mock server. Approvals are one-shot and execute only the exact pending request.",
    }


def create_dashboard_server(
    audit_path: str | Path,
    host: str = "127.0.0.1",
    port: int = 8765,
    demo: DemoController | None = None,
    approvals: ApprovalRegistry | None = None,
) -> ThreadingHTTPServer:
    if not 0 <= port <= 65535:
        raise ValueError("Dashboard port must be between 0 and 65535")
    if host.casefold() != "localhost":
        try:
            address = ipaddress.ip_address(host)
        except ValueError as exc:
            raise ValueError("Dashboard must bind to a loopback address") from exc
        if not address.is_loopback:
            raise ValueError("Dashboard must bind to a loopback address")
    audit_file = Path(audit_path)
    static_file = Path(__file__).with_name("dashboard.html")
    registry = approvals or (demo.approvals if demo else None)

    class DashboardHandler(BaseHTTPRequestHandler):
        def _send(self, status: int, content_type: str, body: bytes) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _json(self, status: int, payload: dict[str, Any]) -> None:
            self._send(
                status,
                "application/json; charset=utf-8",
                json.dumps(payload, ensure_ascii=False).encode("utf-8"),
            )

        def _same_origin(self) -> bool:
            origin = self.headers.get("Origin")
            host_header = self.headers.get("Host", "")
            if not origin or not host_header:
                return False
            try:
                parsed_origin = urlparse(origin)
                hostname = parsed_origin.hostname
            except ValueError:
                return False
            if parsed_origin.scheme != "http" or parsed_origin.netloc.casefold() != host_header.casefold():
                return False
            if hostname is None:
                return False
            if hostname.casefold() == "localhost":
                return True
            try:
                return ipaddress.ip_address(hostname).is_loopback
            except ValueError:
                return False

        def _body(self) -> dict[str, Any] | None:
            try:
                content_length = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                content_length = _MAX_REQUEST_BYTES + 1
            if content_length <= 0 or content_length > _MAX_REQUEST_BYTES:
                self._json(400, {"error": "invalid request size"})
                return None
            try:
                payload = json.loads(self.rfile.read(content_length))
            except (json.JSONDecodeError, UnicodeDecodeError):
                self._json(400, {"error": "invalid JSON"})
                return None
            if not isinstance(payload, dict):
                self._json(400, {"error": "JSON body must be an object"})
                return None
            return payload

        def do_GET(self) -> None:
            path = urlparse(self.path).path
            if path == "/":
                try:
                    body = static_file.read_bytes()
                except OSError:
                    self._send(500, "text/plain; charset=utf-8", b"Dashboard UI file is unavailable.")
                    return
                self._send(200, "text/html; charset=utf-8", body)
                return
            if path == "/api/state":
                try:
                    self._json(200, dashboard_state(audit_file, demo, registry))
                except ValueError:
                    self._json(500, {"error": "audit log unavailable"})
                return
            self._send(404, "text/plain; charset=utf-8", b"Not found.")

        def do_POST(self) -> None:
            if not self._same_origin():
                self._json(403, {"error": "same-origin local requests only"})
                return
            path = urlparse(self.path).path
            payload = self._body()
            if payload is None:
                return
            if path == "/api/demo/run":
                if demo is None:
                    self._json(503, {"error": "demo runtime unavailable"})
                    return
                scenario = payload.get("scenario")
                if not isinstance(scenario, str):
                    self._json(400, {"error": "scenario is required"})
                    return
                try:
                    self._json(200, demo.run_scenario(scenario))
                except ValueError as exc:
                    self._json(400, {"error": str(exc)})
                return
            if path == "/api/demo/approval":
                if demo is None:
                    self._json(503, {"error": "demo runtime unavailable"})
                    return
                try:
                    self._json(200, demo.queue_approval())
                except ValueError as exc:
                    self._json(409, {"error": str(exc)})
                return
            if path == "/api/approval":
                if registry is None:
                    self._json(503, {"error": "approval service unavailable"})
                    return
                call_id = payload.get("call_id")
                action = payload.get("decision")
                if (
                    not isinstance(call_id, str)
                    or not isinstance(action, str)
                    or action not in {"approve_once", "deny"}
                ):
                    self._json(400, {"error": "call_id and approve_once/deny decision are required"})
                    return
                try:
                    resolved = registry.resolve(call_id, action == "approve_once")
                except (OSError, RuntimeError, ValueError):
                    self._json(500, {"error": "approval handoff failed"})
                    return
                if resolved is None:
                    self._json(409, {"error": "approval is expired, consumed, or unknown"})
                    return
                self._json(200, _approval_json(resolved))
                return
            if path == "/api/manifest/repin":
                if demo is None:
                    self._json(503, {"error": "manifest demo unavailable"})
                    return
                candidate_id = payload.get("candidate_id")
                if not isinstance(candidate_id, str):
                    self._json(400, {"error": "candidate_id is required"})
                    return
                try:
                    self._json(200, demo.repin(candidate_id, payload.get("confirmed") is True))
                except ValueError as exc:
                    self._json(409, {"error": str(exc)})
                except (OSError, RuntimeError):
                    self._json(500, {"error": "manifest re-pin failed"})
                return
            self._json(404, {"error": "not found"})

        def log_message(self, format: str, *args: Any) -> None:
            return

    return ThreadingHTTPServer((host, port), DashboardHandler)


def _approval_json(approval: Any) -> dict[str, Any]:
    return {
        "call_id": approval.call_id,
        "status": approval.status,
        "execution": approval.execution,
    }


def serve_dashboard(
    audit_path: str | Path,
    host: str = "127.0.0.1",
    port: int = 8765,
    demo: DemoController | None = None,
    approvals: ApprovalRegistry | None = None,
) -> None:
    server = create_dashboard_server(audit_path, host, port, demo, approvals)
    print(f"MCP TrustGate dashboard running at http://{host}:{server.server_port}/")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
