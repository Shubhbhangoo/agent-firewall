"""Standalone stdlib HTTP server for the v3.9 Universal Enforcement Gateway."""

from __future__ import annotations

import json
import queue
import time
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Mapping, Optional
from urllib.parse import parse_qs, urlparse

from firewall.gateway.adapters import (
    GatewayAnthropicAdapter,
    GatewayHTTPBridge,
    GatewayMCPProxy,
    GatewayOpenAIAdapter,
)
from firewall.gateway.core import EnforcementGateway, GatewayRequest
from firewall.gateway.health import gateway_health
from firewall.gateway.audit import AuditUnavailable


MAX_BODY_BYTES = 256 * 1024


def _header(headers: Mapping[str, str], name: str) -> Optional[str]:
    target = name.lower()
    for k, v in headers.items():
        if str(k).lower() == target and isinstance(v, str):
            return v
    return None


def _bearer(headers: Mapping[str, str]) -> Optional[str]:
    auth = _header(headers, "Authorization")
    if not auth:
        return None
    return auth[7:].strip() if auth.startswith("Bearer ") else auth.strip()


class GatewayRequestHandler(BaseHTTPRequestHandler):
    """Routes standalone gateway HTTP, MCP, OpenAI, Anthropic, and SSE calls."""

    server_version = "AgentFirewallGateway/3.9"
    sys_version = ""

    gateway: EnforcementGateway
    mcp_proxy: GatewayMCPProxy
    openai_adapter: GatewayOpenAIAdapter
    anthropic_adapter: GatewayAnthropicAdapter
    http_bridge: GatewayHTTPBridge
    quiet: bool = False

    def log_message(self, format: str, *args: Any) -> None:
        if self.quiet:
            return
        super().log_message(format, *args)

    def _headers_map(self) -> dict[str, str]:
        return {k: v for k, v in self.headers.items()}

    def _send_security_headers(self) -> None:
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Cache-Control", "no-store")

    def _send_json(self, payload: Mapping[str, Any], status: int = HTTPStatus.OK) -> None:
        body = json.dumps(payload, default=str).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self._send_security_headers()
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _read_json_body(self) -> Optional[dict[str, Any]]:
        raw_len = self.headers.get("Content-Length", "0")
        try:
            length = int(raw_len)
        except ValueError:
            self._send_json({"error": "invalid Content-Length"}, HTTPStatus.BAD_REQUEST)
            return None
        if length < 0:
            self._send_json({"error": "invalid Content-Length"}, HTTPStatus.BAD_REQUEST)
            return None
        if length > MAX_BODY_BYTES:
            # Drain bounded bytes so Windows/keep-alive clients read the 413
            # status instead of hitting a TCP connection reset.
            remaining = min(length, 1024 * 1024)
            while remaining > 0:
                chunk = self.rfile.read(min(remaining, 65536))
                if not chunk:
                    break
                remaining -= len(chunk)
            if length > 1024 * 1024:
                self.close_connection = True
            self._send_json({"error": "request body too large"}, HTTPStatus.REQUEST_ENTITY_TOO_LARGE)
            return None
        raw = self.rfile.read(length) if length else b"{}"
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            self._send_json({"error": "invalid JSON body"}, HTTPStatus.BAD_REQUEST)
            return None
        if not isinstance(parsed, dict):
            self._send_json({"error": "JSON body must be an object"}, HTTPStatus.BAD_REQUEST)
            return None
        return parsed

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        path = parsed.path
        qs = parse_qs(parsed.query)

        if path in ("/health", "/v1/health", "/ready", "/v1/ready"):
            report = gateway_health(self.gateway)
            self._send_json(
                report.to_dict(),
                HTTPStatus.OK if report.ok else HTTPStatus.SERVICE_UNAVAILABLE,
            )
            return

        if path == "/metrics":
            body = self.gateway.metrics.render_prometheus().encode("utf-8")
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self._send_security_headers()
            self.end_headers()
            if self.command != "HEAD":
                self.wfile.write(body)
            return

        if path == "/v1/tenants":
            tenants = []
            for tid in self.gateway.tenants.tenant_ids():
                boundary = self.gateway.tenants.get(tid)
                if boundary is None:
                    continue
                tenants.append(
                    {
                        "tenant_id": tid,
                        "default_profile": boundary.config.default_profile,
                        "allowed_agents_count": len(boundary.config.allowed_agents),
                        "require_witness_quorum": boundary.config.require_witness_quorum,
                    }
                )
            self._send_json({"tenants": tenants})
            return

        if path == "/v1/events":
            tenant = qs.get("tenant", [None])[0]
            try:
                limit = int(qs.get("limit", ["100"])[0])
            except ValueError:
                self._send_json({"error": "invalid limit"}, HTTPStatus.BAD_REQUEST)
                return
            events = self.gateway.events.recent(tenant_id=tenant, limit=min(max(limit, 1), 1000))
            self._send_json({"events": [event.to_dict() for event in events]})
            return

        if path == "/v1/events/stream":
            self._serve_sse(qs)
            return

        self._send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)

    def _serve_sse(self, qs: dict[str, list[str]]) -> None:
        tenant = qs.get("tenant", [None])[0]
        max_events_raw = qs.get("max_events", [None])[0]
        timeout_raw = qs.get("timeout", ["15"])[0]
        try:
            max_events = int(max_events_raw) if max_events_raw is not None else None
            timeout_s = float(timeout_raw)
        except ValueError:
            self._send_json({"error": "invalid stream parameter"}, HTTPStatus.BAD_REQUEST)
            return
        if max_events is not None and max_events < 0:
            self._send_json({"error": "max_events must be non-negative"}, HTTPStatus.BAD_REQUEST)
            return

        sub = self.gateway.events.subscribe(tenant_id=tenant)
        try:
            self.send_response(HTTPStatus.OK)
            self.send_header("Content-Type", "text/event-stream; charset=utf-8")
            self.send_header("Connection", "close")
            self._send_security_headers()
            self.end_headers()
            self.wfile.write(b"retry: 3000\n\n")
            self.wfile.flush()

            sent = 0
            if qs.get("backlog", ["0"])[0] in ("1", "true", "yes"):
                for event in self.gateway.events.recent(tenant_id=tenant, limit=50):
                    self.wfile.write(event.to_sse().encode("utf-8"))
                    self.wfile.flush()
                    sent += 1
                    if max_events is not None and sent >= max_events:
                        return

            deadline = time.monotonic() + min(max(timeout_s, 0.05), 300.0)
            while max_events is None or sent < max_events:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                try:
                    event = sub.get(timeout=min(remaining, 0.5))
                except queue.Empty:
                    continue
                self.wfile.write(event.to_sse().encode("utf-8"))
                self.wfile.flush()
                sent += 1
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass
        finally:
            self.gateway.events.unsubscribe(sub)

    def do_POST(self) -> None:  # noqa: N802
        try:
            self._dispatch_post()
        except AuditUnavailable:
            self._send_json(
                {"error": "audit_unavailable", "retryable": False,
                 "message": "Reconcile execution state before retrying."},
                HTTPStatus.SERVICE_UNAVAILABLE,
            )

    def _dispatch_post(self) -> None:
        path = urlparse(self.path).path
        body = self._read_json_body()
        if body is None:
            return
        headers = self._headers_map()

        if path in ("/v1/authorize", "/v1/execute"):
            req = GatewayRequest(
                transport=str(body.get("transport") or "http"),
                tenant_id=str(
                    body.get("tenant_id")
                    or _header(headers, "X-Tenant-Id")
                    or self.gateway.config.default_tenant
                ),
                agent_id=str(
                    body.get("agent")
                    or body.get("agent_id")
                    or _header(headers, "X-Agent-Id")
                    or ""
                ),
                action=str(body.get("action") or ""),
                arguments=body.get("arguments") if isinstance(body.get("arguments"), dict) else {},
                capability_token=body.get("capability_token") or _bearer(headers),
                nonce=str(body.get("nonce") or _header(headers, "X-Agent-Nonce") or ""),
                chain_id=body.get("chain_id") or _header(headers, "X-Agent-Chain"),
                profile=body.get("profile") or _header(headers, "X-Isolation-Profile"),
                idempotency_key=body.get("idempotency_key") or _header(headers, "X-Idempotency-Key"),
                effect_type=body.get("effect_type"),
                require_quorum=body.get("require_quorum"),
            )
            outcome = (
                self.gateway.evaluate(req)
                if path == "/v1/authorize"
                else self.gateway.execute(req)
            )
            self._send_json(outcome.to_dict(), outcome.status_code)
            return

        if path == "/v1/mcp":
            rpc_response = self.mcp_proxy.handle_jsonrpc(body, headers=headers)
            self._send_json(rpc_response, HTTPStatus.OK)
            return

        if path == "/v1/openai/tool-call":
            tool_call = body.get("tool_call", body)
            try:
                message, outcome = self.openai_adapter.execute_tool_call(
                    tool_call,
                    agent_id=str(body.get("agent") or body.get("agent_id") or _header(headers, "X-Agent-Id") or ""),
                    tenant_id=body.get("tenant_id") or _header(headers, "X-Tenant-Id"),
                    capability_token=body.get("capability_token") or _bearer(headers),
                    nonce=str(body.get("nonce") or _header(headers, "X-Agent-Nonce") or ""),
                    chain_id=body.get("chain_id") or _header(headers, "X-Agent-Chain"),
                    profile=body.get("profile") or _header(headers, "X-Isolation-Profile"),
                    require_quorum=body.get("require_quorum"),
                )
            except (TypeError, ValueError, json.JSONDecodeError) as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return
            self._send_json({"message": message, "outcome": outcome.to_dict()}, outcome.status_code)
            return

        if path == "/v1/anthropic/tool-use":
            block = body.get("tool_use", body)
            try:
                result_block, outcome = self.anthropic_adapter.execute_tool_use(
                    block,
                    agent_id=str(body.get("agent") or body.get("agent_id") or _header(headers, "X-Agent-Id") or ""),
                    tenant_id=body.get("tenant_id") or _header(headers, "X-Tenant-Id"),
                    capability_token=body.get("capability_token") or _bearer(headers),
                    nonce=str(body.get("nonce") or _header(headers, "X-Agent-Nonce") or ""),
                    chain_id=body.get("chain_id") or _header(headers, "X-Agent-Chain"),
                    profile=body.get("profile") or _header(headers, "X-Isolation-Profile"),
                    require_quorum=body.get("require_quorum"),
                )
            except (TypeError, ValueError) as exc:
                self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
                return
            self._send_json({"tool_result": result_block, "outcome": outcome.to_dict()}, outcome.status_code)
            return

        self._send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)


class GatewayHTTPServer(ThreadingHTTPServer):
    """Typed ThreadingHTTPServer hosting the standalone v3.9 gateway."""

    daemon_threads = True
    allow_reuse_address = True


def build_gateway_server(
    gateway: EnforcementGateway,
    *,
    mcp_proxy: Optional[GatewayMCPProxy] = None,
    openai_adapter: Optional[GatewayOpenAIAdapter] = None,
    anthropic_adapter: Optional[GatewayAnthropicAdapter] = None,
    host: Optional[str] = None,
    port: Optional[int] = None,
    quiet: bool = False,
) -> GatewayHTTPServer:
    """Create a configured standalone HTTP gateway server."""
    bound_host = host if host is not None else gateway.config.host
    bound_port = port if port is not None else gateway.config.port
    handler_cls = type(
        "BoundGatewayRequestHandler",
        (GatewayRequestHandler,),
        {
            "gateway": gateway,
            "mcp_proxy": mcp_proxy or GatewayMCPProxy(gateway),
            "openai_adapter": openai_adapter or GatewayOpenAIAdapter(gateway),
            "anthropic_adapter": anthropic_adapter or GatewayAnthropicAdapter(gateway),
            "http_bridge": GatewayHTTPBridge(gateway),
            "quiet": quiet,
        },
    )
    return GatewayHTTPServer((bound_host, bound_port), handler_cls)
