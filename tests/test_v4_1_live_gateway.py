"""Live v4.1 dashboard, CLI and durable gateway integration."""

from __future__ import annotations

import io
import json
import os
import sqlite3
import threading
import urllib.error
import urllib.request
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from unittest.mock import patch

import pytest

from firewall.cli import main
from firewall.gateway.audit import AuditUnavailable
from firewall.gateway.core import EnforcementGateway, GatewayRequest
from firewall.gateway.health import gateway_health
from firewall.gateway.server import build_gateway_server
from firewall.ops.storage import StorageConfig, StorageError
from firewall.sdk import FirewallSDK
from firewall.ui.server import build_server
from firewall.ui.service import Console


@contextmanager
def running(server):
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_port}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join()


def request(url, payload=None):
    raw = json.dumps(payload).encode() if payload is not None else None
    try:
        resp = urllib.request.urlopen(
            urllib.request.Request(
                url, data=raw, headers={"Content-Type": "application/json"}
            ),
            timeout=10,
        )
    except urllib.error.HTTPError as exc:
        resp = exc
    with resp:
        return resp.code, json.load(resp)


def test_sdk_view_has_no_demo_tenants_or_events():
    with FirewallSDK() as sdk:
        view = Console(sdk=sdk)
        overview = view.v40_overview()
        assert overview["mode"] == "sdk"
        assert overview["decisions"] == overview["active_agents"] == 0
        assert not view.v40_evidence()["events"]
        assert not view.v40_agents()["agents"]
        sdk.generate_key("mine")
        sdk.issue(agent="sample", capability="hello")
        assert [a["agent_id"] for a in view.v40_agents()["agents"]] == ["sample"]
        assert view.v40_infrastructure()["storage"]["active_backend"] == "memory"


def test_http_dashboard_shares_real_gateway_and_exposes_storage(tmp_path):
    cfg = StorageConfig("sqlite", str(tmp_path / "live.db"))
    with (
        EnforcementGateway(storage=cfg) as gw,
        running(build_gateway_server(gw, host="127.0.0.1", port=0, quiet=True)) as api,
        running(build_server(gateway=gw, port=0, quiet=True)) as ui,
    ):
        root = ui + "/api/v40/"
        assert request(root + "overview")[1]["decisions"] == 0
        status, result = request(
            api + "/v1/authorize", {"agent_id": "live-user", "action": "missing"}
        )
        assert status >= 400 and not result["allowed"]
        overview = request(root + "overview")[1]
        assert overview["mode"] == "attached"
        assert overview["decisions"] == overview["denied"] == 1
        event = request(root + "evidence")[1]["events"][0]
        assert event["agent_id"] == "live-user"
        storage = request(root + "infrastructure")[1]["storage"]
        assert storage["active_backend"] == "sqlite" and storage["ready"]
        assert storage["migrations"]["checksum_verified"]
        assert request(api + "/ready")[0] == 200
        gw.events.audit.runner.connection.close()
        assert request(api + "/ready")[0] == 503
        code, body = request(
            api + "/v1/authorize", {"agent_id": "live-user", "action": "missing"}
        )
        assert code == 503 and body["retryable"] is False


@pytest.mark.parametrize("backend", ["sqlite", "postgres"])
def test_durable_gateway_concurrency_and_restart(tmp_path, backend):
    if backend == "postgres":
        dsn = os.getenv("AFW_TEST_POSTGRES_DSN")
        if not dsn:
            pytest.skip(
                "set AFW_TEST_POSTGRES_DSN to an isolated PostgreSQL test database"
            )
    else:
        dsn = str(tmp_path / "gateway.db")
    config = StorageConfig(backend, dsn)
    agent = uuid.uuid4().hex
    with EnforcementGateway(storage=config) as gw:

        def record(i):
            return gw.events.emit(
                "gateway.denied",
                tenant_id="default",
                agent_id=agent,
                transport="sdk",
                action=str(i),
                allowed=False,
                reason="denied",
                details={"nested": {"password": "never log me"}},
            )

        with ThreadPoolExecutor(max_workers=4) as workers:
            emissions = list(workers.map(record, range(20)))
        assert len({e.sequence for e in emissions}) == 20
        assert gateway_health(gw).ok
        stored = gw.events.audit.store.query(tenant_id="default", verify=True)
        assert "never log me" not in str(stored)
        assert gw.events.audit.store.verify_integrity() == (True, [])
        sdk = gw.tenants.get("default").sdk
        cap = sdk.issue(
            agent=agent, capability="payments.send", constraints={"amount_max": 100}
        )
        outcome = gw.execute(
            GatewayRequest(
                "sdk",
                "default",
                agent,
                "payments.send",
                {"amount": 5},
                sdk.encode(cap),
                nonce=agent,
            ),
            handler=lambda args: {"ok": True},
        )
        assert outcome.allowed, outcome.reason
    with EnforcementGateway(storage=config) as reopened:
        events = [
            e
            for e in reopened.events.recent(tenant_id="default")
            if e.agent_id == agent
        ]
        assert [e.sequence for e in events[:20]] == sorted(
            e.sequence for e in emissions
        )
        assert "gateway.execution.intent" in [e.event_type for e in events]
        assert events[-1].event_type == "gateway.execution.completed"
        assert not reopened.events.recent(tenant_id="other")
        assert reopened.metrics.summary()["total_decisions"] == 0


def test_audit_failure_stops_tool_and_fails_readiness(tmp_path):
    cfg = StorageConfig("sqlite", str(tmp_path / "db"))
    with EnforcementGateway(storage=cfg) as gw:
        sdk = gw.tenants.get("default").sdk
        cap = sdk.issue(
            agent="worker", capability="payments.send", constraints={"amount_max": 100}
        )
        gw.events.audit.runner.connection.execute("DROP TABLE afw_audit_events")
        with pytest.raises(AuditUnavailable):
            gw.execute(
                GatewayRequest(
                    "sdk",
                    "default",
                    "worker",
                    "payments.send",
                    {"amount": 5},
                    sdk.encode(cap),
                    nonce="one",
                ),
                handler=lambda _: pytest.fail("handler ran"),
            )
        assert not gateway_health(gw).ok


def test_altered_audit_history_refuses_startup(tmp_path):
    cfg = StorageConfig("sqlite", str(tmp_path / "db"))
    with EnforcementGateway(storage=cfg) as gw:
        gw.evaluate(GatewayRequest("sdk", "default", "a", "x"))
    with sqlite3.connect(cfg.dsn) as db:
        db.execute("UPDATE afw_audit_events SET reason='changed'")
    db.close()
    with pytest.raises(StorageError, match="restore recent"):
        EnforcementGateway(storage=cfg)


@pytest.mark.parametrize("json_flag", [True, False])
def test_unreachable_health_has_clean_output(capsys, json_flag):
    with patch(
        "urllib.request.urlopen", side_effect=ConnectionRefusedError("private detail")
    ):
        assert main(["gateway", "health"] + (["--json"] if json_flag else [])) == 1
    out, err = capsys.readouterr()
    assert "private detail" not in out + err
    if json_flag:
        assert not err and json.loads(out)["status"] == "unreachable"
    else:
        assert not out and "unreachable" in err


@pytest.mark.parametrize(
    "body",
    [
        b"<html>error</html>",
        b"[]",
        b'{"ok":"yes"}',
        b'{"ok": true, "status":"healthy"}',
    ],
)
def test_health_http_errors_never_report_success(capsys, body):
    error = urllib.error.HTTPError(
        "http://localhost", 503, "unavailable", {}, io.BytesIO(body)
    )
    with patch("urllib.request.urlopen", side_effect=error):
        assert main(["gateway", "health", "--json"]) == 1
    assert json.loads(capsys.readouterr().out)["ok"] is False


def test_gateway_check_only_uses_storage_config(monkeypatch, tmp_path, capsys):
    monkeypatch.setenv("FIREWALL_STORAGE_BACKEND", "sqlite")
    monkeypatch.setenv("FIREWALL_SQLITE_PATH", str(tmp_path / "cli.db"))
    assert main(["gateway", "start", "--check-only"]) == 0
    assert json.loads(capsys.readouterr().out)["storage"] == "sqlite"
    monkeypatch.setenv("FIREWALL_STORAGE_BACKEND", "postgres")
    monkeypatch.setenv("FIREWALL_POSTGRES_DSN", "bad-secret")
    assert main(["gateway", "start", "--check-only"]) == 1
    assert "bad-secret" not in capsys.readouterr().err
