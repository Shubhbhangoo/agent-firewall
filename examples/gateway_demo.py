"""Self-contained demonstration of the v3.9 Universal Enforcement Gateway."""

from __future__ import annotations

import json

from firewall.gateway import (
    EnforcementGateway,
    GatewayAnthropicAdapter,
    GatewayConfig,
    GatewayHTTPBridge,
    GatewayMCPProxy,
    GatewayOpenAIAdapter,
    GatewayRequest,
    IsolationProfile,
    TenantConfig,
    run_doctor,
)
from firewall.mcp import MCPRequest


def main() -> int:
    config = GatewayConfig(
        default_tenant="acme",
        profiles={
            "standard": IsolationProfile(name="standard", max_argument_bytes=16_384),
            "strict": IsolationProfile(
                name="strict",
                max_argument_bytes=8_192,
                max_execution_seconds=15.0,
                require_nonce=True,
                require_execution_lease=True,
                require_effect_receipt=True,
                require_witness_quorum=True,
            ),
        },
        tenants={
            "acme": TenantConfig(
                tenant_id="acme",
                default_profile="standard",
                allowed_agents=frozenset({"agent-payments"}),
            ),
            "globex": TenantConfig(
                tenant_id="globex",
                default_profile="standard",
                allowed_agents=frozenset({"agent-globex"}),
            ),
        },
        rules=(
            {
                "action": "payments.send",
                "effect": "allow",
                "constraints": {"amount": {"lte": 500}},
                "reason": "central_policy_limit",
            },
        ),
    )

    with EnforcementGateway(config) as gateway:
        calls: list[dict] = []
        gateway.register_tool(
            "payments.send",
            lambda args: (calls.append(dict(args)) or {"status": "sent", "amount": args["amount"]}),
            description="Send a bounded payment with receipt verification.",
            effect_type="payments.send",
        )

        acme = gateway.tenants.get("acme")
        globex = gateway.tenants.get("globex")
        assert acme is not None and globex is not None

        cap = acme.sdk.issue(
            agent="agent-payments",
            capability="payments.send",
            constraints={"amount_max": 100},
        )
        token = acme.sdk.encode(cap)

        # 1. Unified enforcement across all transports.
        mcp = GatewayMCPProxy(gateway)
        openai = GatewayOpenAIAdapter(gateway)
        anthropic = GatewayAnthropicAdapter(gateway)
        http = GatewayHTTPBridge(gateway)

        outcomes = {
            "sdk": gateway.execute(
                GatewayRequest(
                    transport="sdk",
                    tenant_id="acme",
                    agent_id="agent-payments",
                    action="payments.send",
                    arguments={"amount": 25},
                    capability_token=token,
                    nonce="demo-sdk-1",
                )
            ),
            "http": http.execute(
                method="POST",
                path="/payments/send",
                action="payments.send",
                arguments={"amount": 25},
                headers={
                    "Authorization": f"Bearer {token}",
                    "X-Agent-Id": "agent-payments",
                    "X-Tenant-Id": "acme",
                    "X-Agent-Nonce": "demo-http-1",
                },
            ),
            "mcp": mcp.call_tool(
                MCPRequest(
                    agent="agent-payments",
                    tool="payments.send",
                    arguments={"amount": 25},
                    capability_token=token,
                    nonce="demo-mcp-1",
                ),
                tenant_id="acme",
            ),
            "openai": openai.execute_tool_call(
                {
                    "id": "call_demo_1",
                    "type": "function",
                    "function": {"name": "payments.send", "arguments": '{"amount": 25}'},
                },
                agent_id="agent-payments",
                tenant_id="acme",
                capability_token=token,
                nonce="demo-openai-1",
            )[1],
            "anthropic": anthropic.execute_tool_use(
                {
                    "type": "tool_use",
                    "id": "tu_demo_1",
                    "name": "payments.send",
                    "input": {"amount": 25},
                },
                agent_id="agent-payments",
                tenant_id="acme",
                capability_token=token,
                nonce="demo-anthropic-1",
            )[1],
        }

        # 2. Cross-tenant isolation check.
        cross_tenant = gateway.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="globex",
                agent_id="agent-payments",
                action="payments.send",
                arguments={"amount": 25},
                capability_token=token,
                nonce="demo-cross-1",
            )
        )

        # 3. Missing witness quorum check (fails closed before handler runs).
        no_quorum = gateway.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="acme",
                agent_id="agent-payments",
                action="payments.send",
                arguments={"amount": 25},
                capability_token=token,
                nonce="demo-quorum-1",
                require_quorum=True,
            )
        )

        doctor = run_doctor(gateway=gateway)
        summary = {
            "transports": {
                k: {
                    "allowed": v.allowed,
                    "effect_verified": v.effect_verified,
                    "lease_id": v.lease_id is not None,
                }
                for k, v in outcomes.items()
            },
            "cross_tenant_denied": not cross_tenant.allowed,
            "cross_tenant_reason": cross_tenant.reason,
            "missing_quorum_denied": not no_quorum.allowed,
            "missing_quorum_reason": no_quorum.reason,
            "handler_invocations": len(calls),
            "acme_events": len(gateway.events.recent(tenant_id="acme")),
            "globex_events": len(gateway.events.recent(tenant_id="globex")),
            "doctor_status": doctor.status,
        }
        print(json.dumps(summary, indent=2, sort_keys=True))
        assert all(v.allowed and v.effect_verified for v in outcomes.values())
        assert not cross_tenant.allowed
        assert not no_quorum.allowed
        assert len(calls) == 5
        return 0


if __name__ == "__main__":
    raise SystemExit(main())
