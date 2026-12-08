"""Standard-library ThreadingHTTPServer exposing the etch chamber FSM HTTP API."""

from __future__ import annotations

import base64
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
from typing import Any
from urllib.parse import urlparse

from etch_chamber_fsm.chamber_feeder import BufferCeilingError
from etch_chamber_fsm.fab_checkpoint import CheckpointError
from etch_chamber_fsm.runtime import ChamberRemediationRuntime

_STREAM_PATH_RE = re.compile(r"^/api/v1/chambers/([^/]+)/stream$")
_ACTIONS_PATH_RE = re.compile(r"^/api/v1/chambers/([^/]+)/actions$")

REGISTERED_ROUTES = (
    {"method": "GET", "path": "/healthz", "summary": "Service liveness and active policy status"},
    {"method": "GET", "path": "/routes", "summary": "List registered HTTP API routes"},
    {"method": "POST", "path": "/api/v1/chambers/sessions", "summary": "Open chamber session and acquire optimistic lock"},
    {"method": "POST", "path": "/api/v1/chambers/<chamber_id>/stream", "summary": "Stream raw instruction chunk into chamber FSM"},
    {"method": "GET", "path": "/api/v1/chambers/<chamber_id>/actions", "summary": "Inspect committed actions, telemetry, and quarantines"},
    {"method": "POST", "path": "/api/v1/policies/activate", "summary": "Activate new recipe policy version and freeze chambers"},
)


class EtchChamberHttpServer(ThreadingHTTPServer):
    """Threaded HTTP server carrying an injected ChamberRemediationRuntime."""

    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        server_address: tuple[str, int],
        runtime: ChamberRemediationRuntime,
    ) -> None:
        self.runtime = runtime
        super().__init__(server_address, EtchChamberRequestHandler)


class EtchChamberRequestHandler(BaseHTTPRequestHandler):
    """JSON request router for dry-etch chamber streaming control endpoints."""

    server: EtchChamberHttpServer

    def log_message(self, format: str, *args: Any) -> None:
        return

    def _send_json(self, status: int, payload: dict[str, Any]) -> None:
        body = json.dumps(payload, ensure_ascii=False, sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_json_body(self) -> dict[str, Any]:
        length_hdr = self.headers.get("Content-Length", "0")
        try:
            length = int(length_hdr)
        except ValueError as exc:
            raise ValueError("Invalid Content-Length header") from exc
        if length < 0 or length > 2 * 1024 * 1024:
            raise ValueError("Request body size out of bounds")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise ValueError(f"Invalid JSON payload: {exc}") from exc
        if not isinstance(parsed, dict):
            raise ValueError("JSON body must be an object")
        return parsed

    def do_GET(self) -> None:
        path = urlparse(self.path).path
        if path == "/healthz":
            self._send_json(HTTPStatus.OK, self.server.runtime.health_status())
            return
        if path == "/routes":
            self._send_json(HTTPStatus.OK, {"routes": list(REGISTERED_ROUTES)})
            return
        match = _ACTIONS_PATH_RE.match(path)
        if match:
            chamber_id = match.group(1)
            self._send_json(HTTPStatus.OK, self.server.runtime.get_chamber_actions(chamber_id))
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "path": path})

    def do_POST(self) -> None:
        path = urlparse(self.path).path
        try:
            body = self._read_json_body()
        except ValueError as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_request", "message": str(exc)})
            return

        if path == "/api/v1/chambers/sessions":
            self._handle_open_session(body)
            return
        if path == "/api/v1/policies/activate":
            self._handle_activate_policy(body)
            return
        match = _STREAM_PATH_RE.match(path)
        if match:
            self._handle_stream_chunk(match.group(1), body)
            return
        self._send_json(HTTPStatus.NOT_FOUND, {"error": "not_found", "path": path})

    def _handle_open_session(self, body: dict[str, Any]) -> None:
        chamber_id = str(body.get("chamber_id", "")).strip()
        principal_id = str(body.get("principal_id", "")).strip()
        role = str(body.get("role", "operator")).strip()
        maintenance_token = str(body.get("maintenance_token", ""))
        session_id = body.get("session_id")
        max_buffer_bytes = body.get("max_buffer_bytes")
        try:
            res = self.server.runtime.open_session(
                chamber_id=chamber_id,
                principal_id=principal_id,
                role=role,
                maintenance_token=maintenance_token,
                session_id=str(session_id) if session_id else None,
                max_buffer_bytes=int(max_buffer_bytes) if max_buffer_bytes is not None else None,
            )
            self._send_json(HTTPStatus.CREATED, res)
        except (ValueError, BufferCeilingError, CheckpointError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "session_error", "message": str(exc)})

    def _handle_stream_chunk(self, chamber_id: str, body: dict[str, Any]) -> None:
        eof = bool(body.get("eof", False))
        session_id = body.get("session_id")
        if "chunk_b64" in body and body["chunk_b64"] is not None:
            try:
                raw_bytes = base64.b64decode(str(body["chunk_b64"]), validate=True)
            except Exception as exc:
                self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_base64", "message": str(exc)})
                return
        elif "chunk" in body and body["chunk"] is not None:
            raw_bytes = str(body["chunk"]).encode("utf-8")
        else:
            raw_bytes = b""

        try:
            res = self.server.runtime.stream_chunk(
                chamber_id=chamber_id,
                payload=raw_bytes,
                eof=eof,
                session_id=str(session_id) if session_id else None,
            )
            self._send_json(HTTPStatus.OK, res)
        except KeyError as exc:
            self._send_json(HTTPStatus.NOT_FOUND, {"error": "session_not_found", "message": str(exc)})
        except BufferCeilingError as exc:
            self._send_json(
                HTTPStatus.TOO_MANY_REQUESTS,
                {"error": exc.code.value, "message": exc.message, "detail": exc.detail},
            )
        except CheckpointError as exc:
            self._send_json(
                HTTPStatus.CONFLICT,
                {"error": exc.code.value, "message": exc.message, "detail": exc.detail},
            )

    def _handle_activate_policy(self, body: dict[str, Any]) -> None:
        overrides = body.get("overrides", {})
        if not isinstance(overrides, dict):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_overrides", "message": "overrides must be an object"})
            return
        freeze_chambers = body.get("freeze_chambers")
        if freeze_chambers is not None and not isinstance(freeze_chambers, list):
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "invalid_freeze_chambers", "message": "freeze_chambers must be a list"})
            return
        freeze_reason = str(body.get("freeze_reason", "policy_revision_bump"))
        try:
            res = self.server.runtime.activate_policy(
                overrides=overrides,
                freeze_chambers=[str(c) for c in freeze_chambers] if freeze_chambers is not None else None,
                freeze_reason=freeze_reason,
            )
            self._send_json(HTTPStatus.OK, res)
        except (ValueError, CheckpointError) as exc:
            self._send_json(HTTPStatus.BAD_REQUEST, {"error": "policy_error", "message": str(exc)})


def create_http_server(
    host: str = "0.0.0.0",
    port: int = 8000,
    data_dir: str | None = None,
) -> EtchChamberHttpServer:
    runtime = ChamberRemediationRuntime(data_dir=data_dir)
    return EtchChamberHttpServer((host, port), runtime)
