"""Executable contract checks for v3.9 Universal Enforcement Gateway invariants (#31-#33)."""

from __future__ import annotations

import ast
from typing import Any

from firewall.gateway.adapters import (
    GatewayAnthropicAdapter,
    GatewayHTTPBridge,
    GatewayMCPProxy,
    GatewayOpenAIAdapter,
)
from firewall.gateway.config import GatewayConfig, IsolationProfile, TenantConfig
from firewall.gateway.core import EnforcementGateway, GatewayRequest
from firewall.invariants import source
from firewall.invariants.model import InvariantResult, holds, unverifiable, violated
from firewall.mcp import MCPRequest


_FORBIDDEN_SDK_ATTRS = frozenset(
    {
        "_capability_registry",
        "_identity_registry",
        "_task_registry",
        "_posture_engine",
    }
)


def _scan_module(path) -> tuple[set[str], set[str], list[str]]:
    tree = source.parse_module(path)
    called: set[str] = set()
    names: set[str] = set()
    findings: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            called.add(source.called_name(node))
        elif isinstance(node, ast.Name):
            names.add(node.id)
        elif isinstance(node, ast.Attribute):
            names.add(node.attr)
            if node.attr in _FORBIDDEN_SDK_ATTRS:
                findings.append(f"{path.name}:{node.lineno} accesses {node.attr}")
    if "AuthorizationResult" in names or "_result" in called:
        findings.append(f"{path.name} constructs or forwards AuthorizationResult")
    return called, names, findings


def check_transport_enforcement_equivalence() -> InvariantResult:
    """#31: HTTP, MCP, OpenAI, Anthropic, and SDK enforce the exact same boundary."""
    name = "TRANSPORT_ENFORCEMENT_EQUIVALENCE"
    root = source.package_root()
    if root is None:
        return unverifiable(name, "could not locate firewall package root")

    findings: list[str] = []
    for rel in ("gateway/adapters.py", "gateway/server.py"):
        module_path = root / rel
        if not module_path.is_file():
            return unverifiable(name, f"missing module {rel}")
        try:
            called, _names, mod_findings = _scan_module(module_path)
        except source.ParseFailure as exc:
            return unverifiable(name, f"cannot parse {rel}: {exc}")
        findings.extend(mod_findings)
        if not ({"execute", "evaluate"} & called):
            findings.append(f"{rel} does not route calls through EnforcementGateway")

    calls: list[dict[str, Any]] = []
    gateway = EnforcementGateway()
    try:
        boundary = gateway.tenants.get("default")
        assert boundary is not None
        sdk = boundary.sdk
        action = "payments.send"
        gateway.register_tool(action, lambda args: (calls.append(dict(args)) or {"ok": True}))
        mcp = GatewayMCPProxy(gateway)
        openai = GatewayOpenAIAdapter(gateway)
        anthropic = GatewayAnthropicAdapter(gateway)
        http = GatewayHTTPBridge(gateway)

        cap = sdk.issue(agent="agent-eq", capability=action, constraints={"amount_max": 50})
        token = sdk.encode(cap)
        bad_token = "invalid-token-value"

        def run_all(tok: str, amount: int, nonce_prefix: str) -> dict[str, bool]:
            headers = {
                "Authorization": f"Bearer {tok}",
                "X-Agent-Id": "agent-eq",
                "X-Tenant-Id": "default",
                "X-Agent-Nonce": f"{nonce_prefix}-http",
            }
            outcomes = {
                "sdk": gateway.execute(
                    GatewayRequest(
                        transport="sdk",
                        tenant_id="default",
                        agent_id="agent-eq",
                        action=action,
                        arguments={"amount": amount},
                        capability_token=tok,
                        nonce=f"{nonce_prefix}-sdk",
                    )
                ),
                "http": http.execute(
                    method="POST",
                    path="/payments/send",
                    action=action,
                    arguments={"amount": amount},
                    headers=headers,
                ),
                "mcp": mcp.call_tool(
                    MCPRequest(
                        agent="agent-eq",
                        tool=action,
                        arguments={"amount": amount},
                        capability_token=tok,
                        nonce=f"{nonce_prefix}-mcp",
                    )
                ),
                "openai": openai.execute_tool_call(
                    {"id": "call_1", "type": "function", "function": {"name": action, "arguments": {"amount": amount}}},
                    agent_id="agent-eq",
                    capability_token=tok,
                    nonce=f"{nonce_prefix}-openai",
                )[1],
                "anthropic": anthropic.execute_tool_use(
                    {"type": "tool_use", "id": "tu_1", "name": action, "input": {"amount": amount}},
                    agent_id="agent-eq",
                    capability_token=tok,
                    nonce=f"{nonce_prefix}-anthropic",
                )[1],
            }
            return {k: v.allowed for k, v in outcomes.items()}

        allowed_map = run_all(token, 10, "ok")
        if not all(allowed_map.values()):
            findings.append(f"allowed request diverged across transports: {allowed_map}")
        if len(calls) != 5:
            findings.append(f"expected 5 allowed handler calls, got {len(calls)}")

        over_map = run_all(token, 100, "over")
        if any(over_map.values()):
            findings.append(f"over-ceiling request allowed on some transport: {over_map}")

        bad_map = run_all(bad_token, 10, "bad")
        if any(bad_map.values()):
            findings.append(f"invalid token allowed on some transport: {bad_map}")

        sdk.revoke(cap, reason="invariant probe")
        revoked_map = run_all(token, 10, "revoked")
        if any(revoked_map.values()):
            findings.append(f"revoked capability allowed on some transport: {revoked_map}")

        if len(calls) != 5:
            findings.append(f"denied request reached handler (total calls={len(calls)})")
    finally:
        gateway.close()

    if findings:
        return violated(name, "transport enforcement diverged", tuple(findings))
    return holds(
        name,
        "HTTP, MCP, OpenAI, Anthropic, and SDK enforce identical allow/deny verdicts.",
    )


def check_tenant_isolation_soundness() -> InvariantResult:
    """#32: Tenants have isolated SDKs, keys, agents, revocations, and event streams."""
    name = "TENANT_ISOLATION_SOUNDNESS"
    cfg = GatewayConfig(
        default_tenant="tenant-a",
        tenants={
            "tenant-a": TenantConfig(
                tenant_id="tenant-a",
                allowed_agents=frozenset({"agent-a"}),
            ),
            "tenant-b": TenantConfig(
                tenant_id="tenant-b",
                allowed_agents=frozenset({"agent-b"}),
            ),
        },
    )
    findings: list[str] = []
    gateway = EnforcementGateway(cfg)
    try:
        ta = gateway.tenants.get("tenant-a")
        tb = gateway.tenants.get("tenant-b")
        if ta is None or tb is None:
            return violated(name, "configured tenants failed to initialize")
        if ta.sdk is tb.sdk:
            findings.append("tenant-a and tenant-b share a FirewallSDK instance")

        action = "data.read"
        gateway.register_tool(action, lambda args: {"ok": True})

        cap_a = ta.sdk.issue(agent="agent-a", capability=action)
        tok_a = ta.sdk.encode(cap_a)
        cap_b = tb.sdk.issue(agent="agent-b", capability=action)
        tok_b = tb.sdk.encode(cap_b)

        cross_tok = gateway.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="tenant-b",
                agent_id="agent-a",
                action=action,
                capability_token=tok_a,
                nonce="cross-1",
            )
        )
        if cross_tok.allowed:
            findings.append("tenant-a token was accepted inside tenant-b")

        cross_cap = gateway.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="tenant-b",
                agent_id="agent-a",
                action=action,
                capability=cap_a,
                nonce="cross-2",
            )
        )
        if cross_cap.allowed:
            findings.append("tenant-a Capability object was accepted inside tenant-b")

        unknown = gateway.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="tenant-missing",
                agent_id="agent-a",
                action=action,
                capability_token=tok_a,
                nonce="unk-1",
            )
        )
        if unknown.allowed:
            findings.append("unknown tenant request was allowed")

        rogue_agent = gateway.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="tenant-a",
                agent_id="agent-b",
                action=action,
                capability_token=tok_a,
                nonce="rogue-1",
            )
        )
        if rogue_agent.allowed:
            findings.append("disallowed agent was permitted inside tenant-a")

        ta.sdk.revoke(cap_a, reason="tenant isolation probe")
        still_ok_b = gateway.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="tenant-b",
                agent_id="agent-b",
                action=action,
                capability_token=tok_b,
                nonce="b-ok-1",
            )
        )
        if not still_ok_b.allowed:
            findings.append("revoking tenant-a affected tenant-b execution")

        events_b = gateway.events.recent(tenant_id="tenant-b", limit=50)
        if any(event.tenant_id != "tenant-b" for event in events_b):
            findings.append("tenant-b event query leaked another tenant's events")
    finally:
        gateway.close()

    if findings:
        return violated(name, "tenant isolation boundary breached", tuple(findings))
    return holds(
        name,
        "Tenant SDKs, keys, agent lists, revocations, and event streams remain isolated.",
    )


def check_execution_gateway_integrity() -> InvariantResult:
    """#33: Gateway runs execution continuity, receipt verification, quorum, and profile limits."""
    name = "EXECUTION_GATEWAY_INTEGRITY"
    root = source.package_root()
    if root is None:
        return unverifiable(name, "could not locate firewall package root")

    core_path = root / "gateway/core.py"
    if not core_path.is_file():
        return unverifiable(name, "missing gateway/core.py")

    try:
        called, _names, findings = _scan_module(core_path)
    except source.ParseFailure as exc:
        return unverifiable(name, f"cannot parse gateway/core.py: {exc}")

    required_calls = {
        "authorize_execution",
        "reserve_execution",
        "start_execution",
        "complete_execution",
        "abort_execution",
        "prepare_effect",
        "attempt_effect",
        "record_effect_receipt",
        "commit_effect",
    }
    for missing in sorted(required_calls - called):
        findings.append(f"gateway/core.py no longer calls {missing}")

    cfg = GatewayConfig(
        profiles={
            "standard": IsolationProfile(name="standard", max_argument_bytes=128),
        },
        tenants={"default": TenantConfig(tenant_id="default", default_profile="standard")},
    )
    gateway = EnforcementGateway(cfg)
    try:
        boundary = gateway.tenants.get("default")
        assert boundary is not None
        sdk = boundary.sdk
        action = "ops.write"

        # 1. Clean execution with effect verification.
        cap_clean = sdk.issue(agent="agent-gw", capability=action)
        tok_clean = sdk.encode(cap_clean)
        clean = gateway.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="default",
                agent_id="agent-gw",
                action=action,
                arguments={"k": "v"},
                capability_token=tok_clean,
                nonce="gw-1",
                effect_type="ops.write",
            ),
            handler=lambda args: {"written": True},
        )
        if not clean.allowed or not clean.effect_verified or clean.lease_id is None:
            findings.append(f"clean effect-verified execution failed: {clean.reason}")
        else:
            lease_rec = sdk.execution_leases.get(clean.lease_id)
            if lease_rec is None or lease_rec.state.value != "completed":
                findings.append("clean execution lease did not reach completed")

        # 2. Mid-execution revocation must prevent clean completion.
        cap_mid = sdk.issue(agent="agent-gw", capability=action)
        tok_mid = sdk.encode(cap_mid)

        def revoke_during_call(_args: dict[str, Any]) -> dict[str, Any]:
            sdk.revoke(cap_mid, reason="mid-execution probe")
            return {"ran": True}

        mid = gateway.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="default",
                agent_id="agent-gw",
                action=action,
                arguments={"k": "mid"},
                capability_token=tok_mid,
                nonce="gw-2",
            ),
            handler=revoke_during_call,
        )
        if mid.allowed:
            findings.append("mid-execution revocation still reported clean completion")
        elif mid.lease_id is not None:
            rec = sdk.execution_leases.get(mid.lease_id)
            if rec is None or rec.state.value != "revoked" or not rec.executed:
                findings.append("mid-execution revoked lease did not record executed=True/revoked")

        # 3. Missing quorum must fail closed BEFORE handler runs.
        cap_q = sdk.issue(agent="agent-gw", capability=action)
        tok_q = sdk.encode(cap_q)
        q_calls = 0

        def q_handler(_args: dict[str, Any]) -> dict[str, Any]:
            nonlocal q_calls
            q_calls += 1
            return {"ran": True}

        q_out = gateway.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="default",
                agent_id="agent-gw",
                action=action,
                arguments={"k": "q"},
                capability_token=tok_q,
                nonce="gw-3",
                require_quorum=True,
            ),
            handler=q_handler,
        )
        if q_out.allowed or q_calls != 0:
            findings.append("unsatisfied witness quorum did not fail closed before handler")

        # 4. Oversized payload must fail closed BEFORE handler runs.
        size_out = gateway.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="default",
                agent_id="agent-gw",
                action=action,
                arguments={"blob": "x" * 256},
                capability_token=tok_q,
                nonce="gw-4",
            ),
            handler=q_handler,
        )
        if size_out.allowed or q_calls != 0 or size_out.status_code != 413:
            findings.append("oversized argument payload was not rejected before handler")
    finally:
        gateway.close()

    if findings:
        return violated(name, "execution gateway integrity failed", tuple(findings))
    return holds(
        name,
        "Gateway enforces leases, effect verification, quorum fail-closed, and profile limits.",
    )
