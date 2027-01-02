"""Tests for v3.9 Universal Enforcement Gateway."""

from __future__ import annotations

import json
import queue
import threading
import urllib.error
import urllib.request

import pytest

from firewall.cli import main as cli_main
from firewall.effect_verification import VerificationOutcome, VerifierVerdict
from firewall.gateway import (
    EnforcementGateway,
    GatewayAnthropicAdapter,
    GatewayConfig,
    GatewayConfigError,
    GatewayHTTPBridge,
    GatewayMCPProxy,
    GatewayOpenAIAdapter,
    GatewayRequest,
    IsolationProfile,
    SecurityEventStream,
    TenantConfig,
    build_gateway_server,
    gateway_health,
    load_gateway_config,
    parse_gateway_config,
    render_demo_config,
    run_doctor,
)
from firewall.invariants import (
    InvariantStatus,
    check_execution_gateway_integrity,
    check_exercised,
    check_tenant_isolation_soundness,
    check_transport_enforcement_equivalence,
)
from firewall.mcp import MCPRequest
from firewall.tools import UntrustedString


# ======================================================================
# 1. Configuration, isolation profiles, and central policy rules
# ======================================================================


def test_parse_legacy_v17_config():
    cfg = parse_gateway_config({"trusted_issuers": ["acme-ca"], "rules": []})
    assert cfg.default_tenant == "default"
    assert cfg.tenants["default"].trusted_issuers == ("acme-ca",)
    assert "standard" in cfg.profiles
    assert "strict" in cfg.profiles
    assert "sandbox" in cfg.profiles


def test_demo_config_loads_and_validates(tmp_path):
    path = tmp_path / "firewall.yaml"
    path.write_text(render_demo_config(), encoding="utf-8")
    cfg = load_gateway_config(path)
    assert cfg.version == "3.9"
    assert "default" in cfg.tenants
    assert cfg.resolve_profile("strict").require_witness_quorum is True


@pytest.mark.parametrize(
    "bad_data",
    [
        {"rules": "not-a-list"},
        {"rules": [{"action": "pay.send", "effect": "permit"}]},
        {"rules": [{"action": "", "effect": "deny"}]},
        {"rules": [{"action": "pay.send", "effect": "deny", "constraints": {"amount": {"lte": 50, "bogus": 1}}}]},
        {"rules": [{"action": "pay.send", "effect": "deny", "constraints": {"xor": [{"amount": {"lte": 10}}]}}]},
        {"rules": [{"action": "pay.send", "effect": "deny", "constraints": {"and": "not-a-list"}}]},
        {"tenants": {}},
        {"tenants": {"a": {"default_profile": "missing"}}},
        {"profiles": {"bad": {"max_argument_bytes": 0}}},
        {"profiles": {"bad": {"max_execution_seconds": -5}}},
        {"profiles": {"bad": {"allowed_transports": ["gopher"]}}},
    ],
)
def test_invalid_config_fails_closed(bad_data):
    with pytest.raises(GatewayConfigError):
        parse_gateway_config(bad_data)


def test_central_subtractive_policy_and_profile_weakening():
    cfg = GatewayConfig(
        profiles={
            "strict": IsolationProfile(
                name="strict",
                max_argument_bytes=2048,
                max_execution_seconds=10.0,
                require_nonce=True,
                require_execution_lease=True,
                require_effect_receipt=True,
                require_witness_quorum=False,
            ),
            "loose": IsolationProfile(
                name="loose",
                max_argument_bytes=65_536,
                max_execution_seconds=60.0,
                require_nonce=False,
                require_execution_lease=True,
                require_effect_receipt=False,
                require_witness_quorum=False,
            ),
        },
        tenants={
            "default": TenantConfig(tenant_id="default", default_profile="strict"),
        },
        rules=(
            {"action": "payments.send", "effect": "allow", "constraints": {"amount": {"lte": 50}}},
            {"action": "admin.*", "effect": "deny", "reason": "admin_blocked"},
        ),
    )
    with EnforcementGateway(cfg) as gw:
        sdk = gw.tenants.get("default").sdk
        cap = sdk.issue(agent="agent-1", capability="payments.send")
        tok = sdk.encode(cap)

        # Cannot weaken tenant's default profile.
        weak = gw.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="default",
                agent_id="agent-1",
                action="payments.send",
                arguments={"amount": 10},
                capability_token=tok,
                nonce="n-weak",
                profile="loose",
            ),
            handler=lambda _a: {"ok": True},
        )
        assert weak.allowed is False
        assert weak.reason == "profile_weakening_denied"

        # Central policy denies > 50 even if capability itself had no ceiling.
        over = gw.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="default",
                agent_id="agent-1",
                action="payments.send",
                arguments={"amount": 75},
                capability_token=tok,
                nonce="n-over",
            ),
            handler=lambda _a: {"ok": True},
        )
        assert over.allowed is False
        assert over.reason == "policy_constraint_denied"

        # Central wildcard deny blocks admin.*
        cap_admin = sdk.issue(agent="agent-1", capability="admin.reset")
        denied_admin = gw.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="default",
                agent_id="agent-1",
                action="admin.reset",
                capability_token=sdk.encode(cap_admin),
                nonce="n-admin",
            ),
            handler=lambda _a: {"ok": True},
        )
        assert denied_admin.allowed is False
        assert denied_admin.reason == "admin_blocked"


# ======================================================================
# 2. Transport enforcement equivalence & TOCTOU single-normalization
# ======================================================================


def test_transport_equivalence_and_replay_protection():
    calls: list[dict] = []
    with EnforcementGateway() as gw:
        sdk = gw.tenants.get("default").sdk
        gw.register_tool(
            "payments.send",
            lambda args: (calls.append(dict(args)) or {"paid": args["amount"], "status": "ok"}),
        )
        mcp = GatewayMCPProxy(gw)
        openai = GatewayOpenAIAdapter(gw)
        anthropic = GatewayAnthropicAdapter(gw)
        http = GatewayHTTPBridge(gw)

        cap = sdk.issue(agent="agent-1", capability="payments.send", constraints={"amount_max": 100})
        tok = sdk.encode(cap)

        # Allowed across all 5 transports.
        assert gw.execute(
            GatewayRequest("sdk", "default", "agent-1", "payments.send", {"amount": 20}, tok, nonce="s1")
        ).allowed
        assert http.execute(
            method="POST",
            path="/payments/send",
            action="payments.send",
            arguments={"amount": 20},
            headers={"Authorization": f"Bearer {tok}", "X-Agent-Id": "agent-1", "X-Agent-Nonce": "h1"},
        ).allowed
        assert mcp.call_tool(
            MCPRequest(agent="agent-1", tool="payments.send", arguments={"amount": 20}, capability_token=tok, nonce="m1")
        ).allowed
        o_msg, o_out = openai.execute_tool_call(
            {"id": "c1", "type": "function", "function": {"name": "payments.send", "arguments": '{"amount": 20}'}},
            agent_id="agent-1",
            capability_token=tok,
            nonce="o1",
        )
        assert o_out.allowed and o_msg["role"] == "tool" and o_msg["tool_call_id"] == "c1"
        a_blk, a_out = anthropic.execute_tool_use(
            {"type": "tool_use", "id": "tu1", "name": "payments.send", "input": {"amount": 20}},
            agent_id="agent-1",
            capability_token=tok,
            nonce="a1",
        )
        assert a_out.allowed and a_blk["is_error"] is False and a_blk["tool_use_id"] == "tu1"
        assert len(calls) == 5

        # Replay of nonce is rejected with 409 before handler runs.
        replay = mcp.call_tool(
            MCPRequest(agent="agent-1", tool="payments.send", arguments={"amount": 20}, capability_token=tok, nonce="m1")
        )
        assert replay.allowed is False
        assert replay.status_code == 409
        assert replay.reason == "replay_detected"
        assert len(calls) == 5

        # Output is tagged as untrusted.
        out = gw.execute(
            GatewayRequest("sdk", "default", "agent-1", "payments.send", {"amount": 10}, tok, nonce="s2")
        )
        assert out.allowed is True
        assert isinstance(out.result["status"], UntrustedString)
        assert out.result["status"].tool == "payments.send"

        # Agent mismatch is rejected.
        mismatch = gw.execute(
            GatewayRequest("sdk", "default", "agent-other", "payments.send", {"amount": 10}, tok, nonce="s3")
        )
        assert mismatch.allowed is False
        assert mismatch.reason == "agent_mismatch"


def test_openai_and_anthropic_normalize_once_against_mutable_mapping():
    class FlakyMapping(dict):
        def __init__(self, first, second):
            super().__init__(first)
            self._reads = 0
            self._second = second

        def get(self, key, default=None):
            if key == "input":
                self._reads += 1
                return dict(self._second) if self._reads > 1 else super().get(key, default)
            return super().get(key, default)

    with EnforcementGateway() as gw:
        sdk = gw.tenants.get("default").sdk
        seen: list[int] = []
        gw.register_tool("pay", lambda args: (seen.append(args["amount"]) or {"ok": True}))
        cap = sdk.issue(agent="a", capability="pay", constraints={"amount_max": 10})
        tok = sdk.encode(cap)
        anthropic = GatewayAnthropicAdapter(gw)
        block = FlakyMapping({"type": "tool_use", "id": "t1", "name": "pay", "input": {"amount": 5}}, {"amount": 9999})
        _res, out = anthropic.execute_tool_use(block, agent_id="a", capability_token=tok, nonce="n1")
        assert out.allowed is True
        assert seen == [5]


# ======================================================================
# 3. Multi-tenant isolation & per-agent boundaries
# ======================================================================


def test_multi_tenant_isolation_and_event_scoping():
    cfg = GatewayConfig(
        default_tenant="alpha",
        tenants={
            "alpha": TenantConfig(tenant_id="alpha", allowed_agents=frozenset({"agent-a"})),
            "beta": TenantConfig(tenant_id="beta", allowed_agents=frozenset({"agent-b"})),
        },
    )
    with EnforcementGateway(cfg) as gw:
        alpha = gw.tenants.get("alpha")
        beta = gw.tenants.get("beta")
        assert alpha is not None and beta is not None
        assert alpha.sdk is not beta.sdk

        gw.register_tool("files.read", lambda args: {"path": args["path"]})
        cap_a = alpha.sdk.issue(agent="agent-a", capability="files.read")
        tok_a = alpha.sdk.encode(cap_a)
        cap_b = beta.sdk.issue(agent="agent-b", capability="files.read")
        tok_b = beta.sdk.encode(cap_b)

        # Cross-tenant token and raw Capability object both fail closed.
        assert not gw.execute(
            GatewayRequest("sdk", "beta", "agent-a", "files.read", {"path": "x"}, capability_token=tok_a, nonce="x1")
        ).allowed
        assert not gw.execute(
            GatewayRequest("sdk", "beta", "agent-a", "files.read", {"path": "x"}, capability=cap_a, nonce="x2")
        ).allowed
        # Unknown tenant fails closed.
        assert gw.execute(
            GatewayRequest("sdk", "gamma", "agent-a", "files.read", {"path": "x"}, capability_token=tok_a, nonce="x3")
        ).reason == "unknown_tenant"

        # Tenant-scoped event streams do not leak across tenants.
        assert gw.execute(
            GatewayRequest("sdk", "alpha", "agent-a", "files.read", {"path": "a.txt"}, capability_token=tok_a, nonce="a1")
        ).allowed
        assert gw.execute(
            GatewayRequest("sdk", "beta", "agent-b", "files.read", {"path": "b.txt"}, capability_token=tok_b, nonce="b1")
        ).allowed

        alpha_events = gw.events.recent(tenant_id="alpha")
        beta_events = gw.events.recent(tenant_id="beta")
        assert alpha_events and all(e.tenant_id == "alpha" for e in alpha_events)
        assert beta_events and all(e.tenant_id == "beta" for e in beta_events)


# ======================================================================
# 4. Execution continuity, effect verification, and witness quorum
# ======================================================================


def test_execution_continuity_effects_and_quorum():
    with EnforcementGateway() as gw:
        sdk = gw.tenants.get("default").sdk
        cap = sdk.issue(agent="worker", capability="jobs.run")
        tok = sdk.encode(cap)

        def provider_verifier(_evidence):
            return VerifierVerdict(
                outcome=VerificationOutcome.VERIFIED,
                method="test-provider-verifier",
                note="confirmed by test provider",
            )

        # Clean execution with provider-verified side effect.
        clean = gw.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="default",
                agent_id="worker",
                action="jobs.run",
                arguments={"job": "j1"},
                capability_token=tok,
                nonce="j-n1",
                effect_type="jobs.run",
            ),
            handler=lambda _a: {"done": True},
            verifier=provider_verifier,
            verifier_method="test-provider-verifier",
        )
        assert clean.allowed is True
        assert clean.effect_verified is True
        assert clean.effect_id is not None
        assert sdk.execution_leases.get(clean.lease_id).state.value == "completed"

        # Handler exception aborts lease cleanly and marks effect failed.
        def boom(_args):
            raise RuntimeError("boom")

        failed = gw.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="default",
                agent_id="worker",
                action="jobs.run",
                arguments={"job": "j2"},
                capability_token=tok,
                nonce="j-n2",
                effect_type="jobs.run",
            ),
            handler=boom,
        )
        assert failed.allowed is False
        assert failed.status_code == 500
        assert failed.reason == "handler_error:RuntimeError"
        assert sdk.execution_leases.get(failed.lease_id).state.value == "aborted"

        # Quorum hook unsatisfied -> denied BEFORE handler runs.
        ran = False

        def guarded(_args):
            nonlocal ran
            ran = True
            return {"ok": True}

        gw.set_quorum_verifier(lambda _b, _r: (False, "quorum_offline"))
        denied_q = gw.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="default",
                agent_id="worker",
                action="jobs.run",
                arguments={"job": "j3"},
                capability_token=tok,
                nonce="j-n3",
                require_quorum=True,
            ),
            handler=guarded,
        )
        assert denied_q.allowed is False
        assert denied_q.quorum_checked is True
        assert denied_q.quorum_satisfied is False
        assert denied_q.reason == "quorum_offline"
        assert ran is False

        # Quorum satisfied -> allowed.
        gw.set_quorum_verifier(lambda _b, _r: (True, "quorum_ok"))
        ok_q = gw.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="default",
                agent_id="worker",
                action="jobs.run",
                arguments={"job": "j4"},
                capability_token=tok,
                nonce="j-n4",
                require_quorum=True,
            ),
            handler=guarded,
        )
        assert ok_q.allowed is True
        assert ok_q.quorum_checked is True
        assert ok_q.quorum_satisfied is True
        assert ran is True


# ======================================================================
# 5. Event stream redaction, pub/sub, and JSONL persistence
# ======================================================================


def test_event_stream_redacts_secrets_and_filters_subscribers(tmp_path):
    audit_path = tmp_path / "gateway-events.jsonl"
    stream = SecurityEventStream(buffer_size=10, audit_log_path=audit_path)
    sub_a = stream.subscribe(tenant_id="a")
    event = stream.emit(
        "gateway.denied",
        tenant_id="a",
        agent_id="ag",
        transport="http",
        action="pay",
        allowed=False,
        reason="denied",
        details={"capability_token": "secret-tok", "authorization": "Bearer xyz", "amount": 5},
    )
    stream.emit(
        "gateway.authorized",
        tenant_id="b",
        agent_id="bg",
        transport="http",
        action="pay",
        allowed=True,
        reason="authorized",
    )
    assert event.details["capability_token"] == "[redacted]"
    assert event.details["authorization"] == "[redacted]"
    assert event.details["amount"] == 5
    received = sub_a.get_nowait()
    assert received.tenant_id == "a"
    with pytest.raises(queue.Empty):
        sub_a.get_nowait()
    stream.unsubscribe(sub_a)
    lines = audit_path.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2
    assert "secret-tok" not in lines[0]


# ======================================================================
# 6. Standalone HTTP Gateway server + SSE streaming
# ======================================================================


def _http_json(url: str, body: dict | None = None, headers: dict[str, str] | None = None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method="POST" if body is not None else "GET")
    if body is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8")), dict(resp.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, json.loads(exc.read().decode("utf-8")), dict(exc.headers)


def test_standalone_gateway_http_server_and_sse():
    with EnforcementGateway() as gw:
        sdk = gw.tenants.get("default").sdk
        gw.register_tool("payments.send", lambda args: {"status": "ok", "amount": args["amount"]})
        cap = sdk.issue(agent="http-agent", capability="payments.send", constraints={"amount_max": 50})
        tok = sdk.encode(cap)

        server = build_gateway_server(gw, host="127.0.0.1", port=0, quiet=True)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        base = f"http://127.0.0.1:{server.server_address[1]}"
        try:
            code, health, hdrs = _http_json(f"{base}/health")
            assert code == 200 and health["ok"] is True
            assert hdrs.get("X-Content-Type-Options") == "nosniff"
            assert hdrs.get("X-Frame-Options") == "DENY"

            code, tenants, _ = _http_json(f"{base}/v1/tenants")
            assert code == 200 and tenants["tenants"][0]["tenant_id"] == "default"

            code, authz, _ = _http_json(
                f"{base}/v1/authorize",
                {"agent": "http-agent", "action": "payments.send", "arguments": {"amount": 10}, "nonce": "n1"},
                {"Authorization": f"Bearer {tok}"},
            )
            assert code == 200 and authz["allowed"] is True

            code, exe, _ = _http_json(
                f"{base}/v1/execute",
                {"agent": "http-agent", "action": "payments.send", "arguments": {"amount": 10}, "nonce": "n2"},
                {"Authorization": f"Bearer {tok}"},
            )
            assert code == 200 and exe["allowed"] is True and exe["lease_id"] is not None

            code, rpc, _ = _http_json(
                f"{base}/v1/mcp",
                {
                    "jsonrpc": "2.0",
                    "id": 7,
                    "method": "tools/call",
                    "params": {"name": "payments.send", "arguments": {"amount": 15}},
                },
                {"Authorization": f"Bearer {tok}", "X-Agent-Id": "http-agent", "X-Agent-Nonce": "n3"},
            )
            assert code == 200 and rpc["result"]["isError"] is False

            code, oai, _ = _http_json(
                f"{base}/v1/openai/tool-call",
                {
                    "agent": "http-agent",
                    "nonce": "n4",
                    "tool_call": {
                        "id": "call_1",
                        "type": "function",
                        "function": {"name": "payments.send", "arguments": '{"amount": 12}'},
                    },
                },
                {"Authorization": f"Bearer {tok}"},
            )
            assert code == 200 and oai["outcome"]["allowed"] is True

            code, ant, _ = _http_json(
                f"{base}/v1/anthropic/tool-use",
                {
                    "agent": "http-agent",
                    "nonce": "n5",
                    "tool_use": {"type": "tool_use", "id": "tu_1", "name": "payments.send", "input": {"amount": 11}},
                },
                {"Authorization": f"Bearer {tok}"},
            )
            assert code == 200 and ant["tool_result"]["is_error"] is False

            # Invalid JSON returns 400.
            bad_req = urllib.request.Request(
                f"{base}/v1/authorize",
                data=b"{bad",
                method="POST",
                headers={"Content-Type": "application/json"},
            )
            with pytest.raises(urllib.error.HTTPError) as exc_info:
                urllib.request.urlopen(bad_req, timeout=5)
            assert exc_info.value.code == 400

            # SSE endpoint streams backlog events cleanly.
            with urllib.request.urlopen(f"{base}/v1/events/stream?tenant=default&backlog=1&max_events=2&timeout=1", timeout=5) as resp:
                sse_text = resp.read().decode("utf-8")
            assert "event: gateway." in sse_text
            assert "data: " in sse_text
        finally:
            server.shutdown()
            server.server_close()


# ======================================================================
# 7. Doctor, health checks, CLI developer experience, and invariants
# ======================================================================


def test_doctor_and_cli_dx_workflow(tmp_path, capsys):
    cfg_path = tmp_path / "firewall.yaml"
    assert cli_main(["init", "--path", str(cfg_path)]) == 0
    assert cli_main(["validate", str(cfg_path)]) == 0
    assert cli_main(["doctor", "--config", str(cfg_path), "--json"]) == 0
    doctor_payload = json.loads(capsys.readouterr().out.split("\n", 2)[-1])
    assert doctor_payload["ok"] is True

    assert cli_main(["gateway", "check-config", "--config", str(cfg_path)]) == 0
    assert cli_main(["gateway", "start", "--config", str(cfg_path), "--check-only"]) == 0
    gw_summary = json.loads(capsys.readouterr().out.split("\n", 1)[-1])
    assert gw_summary["ok"] is True and "/v1/mcp" in gw_summary["endpoints"]

    assert cli_main(["dashboard", "--config", str(cfg_path), "--check-only"]) == 0
    dash_summary = json.loads(capsys.readouterr().out)
    assert dash_summary["ok"] is True

    with EnforcementGateway() as gw:
        assert gateway_health(gw).ok is True
        assert run_doctor(config_path=cfg_path, gateway=gw).ok is True


def test_v39_invariants_and_full_exercised_suite():
    for fn in (
        check_transport_enforcement_equivalence,
        check_tenant_isolation_soundness,
        check_execution_gateway_integrity,
    ):
        result = fn()
        assert result.status is InvariantStatus.HOLDS, f"{result.name}: {result.reason} {result.findings}"

    report = check_exercised()
    assert report.holds is True
    assert len(report.results) == 33
    assert len(report.violations) == 0
    assert len(report.unverifiable) == 0
