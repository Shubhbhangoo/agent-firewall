"""CLI commands for v3.9 Universal Enforcement Gateway (`doctor`, `gateway`, `dashboard`)."""

from __future__ import annotations

import argparse
import http.client
import threading
import json
import sys
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

from firewall.gateway.config import (
    GatewayConfig,
    GatewayConfigError,
    load_gateway_config,
)
from firewall.gateway.core import EnforcementGateway
from firewall.gateway.health import run_doctor
from firewall.gateway.server import build_gateway_server
from firewall.ops.storage import StorageConfig, StorageError


def register(subparsers: Any) -> None:
    doctor = subparsers.add_parser(
        "doctor",
        help="Check runtime dependencies, configuration, invariants, and gateway readiness.",
    )
    doctor.add_argument(
        "--config",
        default=None,
        help="Path to gateway configuration YAML (defaults to ./firewall.yaml if present).",
    )
    doctor.add_argument("--json", action="store_true", dest="as_json")

    gateway = subparsers.add_parser(
        "gateway",
        help="Operate the standalone v3.9 Universal Enforcement Gateway.",
    )
    gw_sub = gateway.add_subparsers(dest="gateway_command", required=True)

    gw_start = gw_sub.add_parser(
        "start",
        help="Start the standalone Agent Firewall gateway server.",
    )
    gw_start.add_argument("--config", default=None, help="Path to gateway configuration YAML.")
    gw_start.add_argument("--host", default=None, help="Bind host override.")
    gw_start.add_argument("--port", type=int, default=None, help="Bind port override.")
    gw_start.add_argument("--dashboard-port", type=int, help="Serve the live read-only dashboard on this port.")
    gw_start.add_argument("--dashboard-host", default="127.0.0.1", help="Private dashboard bind address.")
    gw_start.add_argument(
        "--demo",
        action="store_true",
        help="Use built-in local demonstration config and demo tools.",
    )
    gw_start.add_argument(
        "--check-only",
        action="store_true",
        help="Validate setup, print startup summary JSON, and exit without serving.",
    )

    gw_check = gw_sub.add_parser(
        "check-config",
        help="Validate a gateway configuration YAML file.",
    )
    gw_check.add_argument("--config", default="firewall.yaml", help="Configuration path.")
    gw_check.add_argument("--json", action="store_true", dest="as_json")

    gw_health = gw_sub.add_parser(
        "health",
        help="Query /health on a running gateway instance.",
    )
    gw_health.add_argument("--url", default="http://127.0.0.1:8440", help="Gateway base URL.")
    gw_health.add_argument("--json", action="store_true", dest="as_json")

    dashboard = subparsers.add_parser(
        "dashboard",
        help="Start the local Agent Firewall browser console / dashboard.",
    )
    dashboard.add_argument("--config", default=None, help="Optional configuration path.")
    dashboard.add_argument("--host", default="127.0.0.1", help="Bind host.")
    dashboard.add_argument("--port", type=int, default=8441, help="Bind port.")
    dashboard.add_argument(
        "--control",
        action="store_true",
        help="Enable the authenticated local control plane.",
    )
    dashboard.add_argument(
        "--check-only",
        action="store_true",
        help="Validate startup and exit without serving.",
    )


def _register_demo_tools(gateway: EnforcementGateway) -> None:
    gateway.register_tool(
        "payments.send",
        lambda args: {"status": "sent", "amount": args.get("amount", 0)},
        description="Send a bounded payment (local demo tool).",
        parameters={
            "type": "object",
            "properties": {"amount": {"type": "number"}},
        },
    )
    gateway.register_tool(
        "files.read",
        lambda args: {"path": args.get("path", ""), "content": "demo-content"},
        description="Read a file inside allowed policy bounds (local demo tool).",
        parameters={
            "type": "object",
            "properties": {"path": {"type": "string"}},
        },
    )
    gateway.register_tool(
        "http.GET.status",
        lambda args: {"status": "ok", "gateway": "3.9"},
        description="Return gateway demo status.",
        parameters={"type": "object", "properties": {}},
    )


def _print_doctor(report: Any, as_json: bool) -> None:
    if as_json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True))
        return
    print(f"Agent Firewall Doctor: {report.status.upper()}")
    for item in report.checks:
        marker = {"ok": "PASS", "warn": "WARN", "fail": "FAIL"}.get(item.status, item.status.upper())
        print(f"  [{marker}] {item.name}: {item.detail}")


def _load_config_for_start(config_path: str | None, demo: bool) -> GatewayConfig:
    if config_path is not None:
        return load_gateway_config(config_path)
    default_path = Path("firewall.yaml")
    if default_path.exists():
        return load_gateway_config(default_path)
    if demo:
        return GatewayConfig()
    return GatewayConfig()


def _command_doctor(args: argparse.Namespace) -> int:
    report = run_doctor(config_path=args.config)
    _print_doctor(report, args.as_json)
    return 0 if report.ok else 1


def _command_gateway_check_config(args: argparse.Namespace) -> int:
    try:
        config = load_gateway_config(args.config)
    except GatewayConfigError as exc:
        if args.as_json:
            print(json.dumps({"ok": False, "error": str(exc)}, indent=2))
        else:
            print(f"error: {exc}", file=sys.stderr)
        return 1
    if args.as_json:
        print(json.dumps({"ok": True, "config": config.to_dict()}, indent=2, sort_keys=True))
    else:
        print(
            f"valid gateway config: {args.config} "
            f"({len(config.tenants)} tenant(s), {len(config.profiles)} profile(s))"
        )
    return 0


def _command_gateway_health(args: argparse.Namespace) -> int:
    url = args.url.rstrip("/") + "/health"
    try:
        try:
            response = urllib.request.urlopen(url, timeout=5)
        except urllib.error.HTTPError as exc:
            response = exc
        with response as resp:
            code = resp.status
            raw = resp.read(1048577)
            if len(raw) > 1048576:
                raise ValueError
            payload = json.loads(raw.decode("utf-8"))
            if not isinstance(payload, dict) or type(payload.get("ok")) is not bool:
                raise ValueError
            if payload.get("status") not in ("healthy", "degraded", "unhealthy"):
                raise ValueError
    except (ValueError, RecursionError, OSError, http.client.HTTPException) as exc:
        reason = "invalid_response" if isinstance(exc, (ValueError, RecursionError)) else "unreachable"
        if args.as_json:
            print(json.dumps({"ok": False, "status": reason, "error": type(exc).__name__}))
        else:
            print(f"error: gateway {reason} ({type(exc).__name__})", file=sys.stderr)
        return 1
    if code != 200 or payload["status"] == "unhealthy":
        payload["ok"] = False
    if args.as_json:
        print(json.dumps(payload, indent=2, sort_keys=True))
    else:
        print(f"gateway {payload.get('status', 'unknown')} (HTTP {code})")
    return 0 if payload["ok"] else 1


def _command_gateway_start(args: argparse.Namespace) -> int:
    try:
        config = _load_config_for_start(args.config, args.demo)
    except GatewayConfigError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1

    try:
        gateway = EnforcementGateway(config, storage=StorageConfig.from_env())
    except StorageError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    try:
        if args.demo:
            _register_demo_tools(gateway)
        host = args.host or config.host
        port = args.port if args.port is not None else config.port
        if args.check_only:
            summary = {
                "ok": True,
                "mode": "check-only",
                "storage": gateway.events.audit.backend if gateway.events.audit else "memory",
                "host": host,
                "port": port,
                "tenants": list(gateway.tenants.tenant_ids()),
                "profiles": sorted(config.profiles.keys()),
                "tools": sorted(t.action for t in gateway.list_tools()),
                "endpoints": [
                    "/health",
                    "/ready",
                    "/v1/tenants",
                    "/v1/authorize",
                    "/v1/execute",
                    "/v1/mcp",
                    "/v1/openai/tool-call",
                    "/v1/anthropic/tool-use",
                    "/v1/events",
                    "/v1/events/stream",
                ],
            }
            print(json.dumps(summary, indent=2, sort_keys=True))
            return 0

        dashboard = None
        thread = None
        server = build_gateway_server(gateway, host=host, port=port, quiet=False)
        try:
            if args.dashboard_port is not None:
                from firewall.ui.server import build_server
                dashboard = build_server(
                    gateway=gateway, host=args.dashboard_host, port=args.dashboard_port,
                )
                thread = threading.Thread(target=dashboard.serve_forever, daemon=True)
                thread.start()
                print(f"Read-only dashboard at http://{args.dashboard_host}:{dashboard.server_port} (private access only)")
            _serve_gateway(server, gateway)
        finally:
            if dashboard is not None:
                if thread is not None and thread.is_alive():
                    dashboard.shutdown()
                    thread.join()
                dashboard.server_close()
            server.server_close()
        return 0
    finally:
        gateway.close()


def _serve_gateway(server, gateway: EnforcementGateway) -> None:
    bound_host, bound_port = server.server_address[:2]
    print(
        "Agent Firewall Universal Enforcement Gateway v4.1\n"
        f"  listening: http://{bound_host}:{bound_port}\n"
        f"  health:    http://{bound_host}:{bound_port}/health\n"
        f"  events:    http://{bound_host}:{bound_port}/v1/events/stream\n"
        f"  mcp:       http://{bound_host}:{bound_port}/v1/mcp\n"
        f"  openai:    http://{bound_host}:{bound_port}/v1/openai/tool-call\n"
        f"  anthropic: http://{bound_host}:{bound_port}/v1/anthropic/tool-use\n"
        f"  tenants:   {', '.join(gateway.tenants.tenant_ids())}\n"
        "  Ctrl+C to stop",
        flush=True,
    )
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


def _command_dashboard(args: argparse.Namespace) -> int:
    if args.config is not None:
        try:
            config = load_gateway_config(args.config)
        except GatewayConfigError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 1
        gateway = EnforcementGateway(config)
        default_boundary = gateway.tenants.get(config.default_tenant)
        sdk = default_boundary.sdk if default_boundary is not None else None
    else:
        gateway = None
        sdk = None

    try:
        if args.check_only:
            print(
                json.dumps(
                    {
                        "ok": True,
                        "mode": "check-only",
                        "host": args.host,
                        "port": args.port,
                        "control": bool(args.control),
                        "config_loaded": args.config is not None,
                        "source": "configuration" if gateway else "demo",
                    },
                    indent=2,
                    sort_keys=True,
                )
            )
            return 0
        from firewall.ui.server import serve

        print("Standalone configuration preview." if gateway else "Standalone demo with simulated activity.")
        print("For live traffic, run firewall gateway start --dashboard-port 8441")
        serve(
            host=args.host,
            port=args.port,
            sdk=sdk,
            gateway=gateway,
            configured_only=gateway is not None,
            control=bool(args.control),
        )
        return 0
    finally:
        if gateway is not None:
            gateway.close()


def run(args: argparse.Namespace) -> int:
    if args.command == "doctor":
        return _command_doctor(args)
    if args.command == "dashboard":
        return _command_dashboard(args)
    if args.command == "gateway":
        if args.gateway_command == "start":
            return _command_gateway_start(args)
        if args.gateway_command == "check-config":
            return _command_gateway_check_config(args)
        if args.gateway_command == "health":
            return _command_gateway_health(args)
    print(f"error: unknown command {args.command!r}", file=sys.stderr)
    return 2
