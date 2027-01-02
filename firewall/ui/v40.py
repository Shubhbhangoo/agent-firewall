"""v4.0 operational security platform projections for the browser dashboard.

Read-oriented projection layer exposing the eight operational sections:
Overview, Agents, Policies, Executions, Witnesses, Incidents, Evidence, and
Infrastructure. Contains no authorization logic and constructs no
``AuthorizationResult``.
"""

from __future__ import annotations

import hashlib
import json
import threading
import time
from typing import Any, Mapping, Optional

import yaml

from firewall.gateway.adapters import (
    GatewayAnthropicAdapter,
    GatewayHTTPBridge,
    GatewayMCPProxy,
    GatewayOpenAIAdapter,
)
from firewall.gateway.config import (
    GatewayConfig,
    GatewayConfigError,
    IsolationProfile,
    TenantConfig,
    parse_gateway_config,
)
from firewall.gateway.core import EnforcementGateway, GatewayRequest
from firewall.gateway.health import gateway_health
from firewall.invariants import INVARIANTS
from firewall.mcp import MCPRequest
from firewall.sdk import FirewallSDK


def _build_demo_gateway() -> tuple[EnforcementGateway, list[dict[str, Any]]]:
    """Create a real exercised gateway workspace for the flagship dashboard."""
    cfg = GatewayConfig(
        default_tenant="acme",
        profiles={
            "standard": IsolationProfile(name="standard", max_argument_bytes=65_536),
            "strict": IsolationProfile(
                name="strict",
                max_argument_bytes=32_768,
                max_execution_seconds=15.0,
                require_nonce=True,
                require_execution_lease=True,
                require_effect_receipt=True,
                require_witness_quorum=True,
            ),
            "sandbox": IsolationProfile(
                name="sandbox",
                max_argument_bytes=16_384,
                max_execution_seconds=10.0,
            ),
        },
        tenants={
            "acme": TenantConfig(
                tenant_id="acme",
                default_profile="standard",
                allowed_agents=frozenset({"agent-payments", "agent-analyst", "agent-ops"}),
            ),
            "globex": TenantConfig(
                tenant_id="globex",
                default_profile="sandbox",
                allowed_agents=frozenset({"agent-reader"}),
            ),
        },
        rules=(
            {
                "action": "payments.send",
                "effect": "allow",
                "constraints": {"amount": {"lte": 500}},
                "reason": "central_payment_limit",
            },
            {
                "action": "admin.*",
                "effect": "deny",
                "reason": "admin_action_blocked",
            },
        ),
    )
    gw = EnforcementGateway(cfg)
    acme = gw.tenants.get("acme")
    globex = gw.tenants.get("globex")
    assert acme is not None and globex is not None

    gw.register_tool(
        "payments.send",
        lambda args: {"status": "settled", "amount": args.get("amount", 0)},
        description="Execute a bounded payment.",
        effect_type="payments.send",
    )
    gw.register_tool(
        "files.read",
        lambda args: {"path": args.get("path", ""), "bytes": 128},
        description="Read an approved workspace file.",
    )

    cap_pay = acme.sdk.issue(
        agent="agent-payments",
        capability="payments.send",
        constraints={"amount_max": 200},
    )
    tok_pay = acme.sdk.encode(cap_pay)
    cap_read = globex.sdk.issue(agent="agent-reader", capability="files.read")
    tok_read = globex.sdk.encode(cap_read)
    cap_ops = acme.sdk.issue(agent="agent-ops", capability="payments.send", constraints={"amount_max": 100})
    tok_ops = acme.sdk.encode(cap_ops)

    # Register grants with Aegis so Agents panel reflects real lifecycle states.
    if acme.sdk.aegis is not None:
        acme.sdk.aegis.register(acme.sdk.fingerprint(cap_pay), agent_id="agent-payments", capability="payments.send")
        acme.sdk.aegis.register(acme.sdk.fingerprint(cap_ops), agent_id="agent-ops", capability="payments.send")

    # Exercise all 5 transports.
    mcp = GatewayMCPProxy(gw)
    openai = GatewayOpenAIAdapter(gw)
    anthropic = GatewayAnthropicAdapter(gw)
    http = GatewayHTTPBridge(gw)

    outcomes = [
        gw.execute(GatewayRequest("sdk", "acme", "agent-payments", "payments.send", {"amount": 40}, tok_pay, nonce="d1")),
        http.execute(
            method="POST",
            path="/payments/send",
            action="payments.send",
            arguments={"amount": 25},
            headers={"Authorization": f"Bearer {tok_pay}", "X-Agent-Id": "agent-payments", "X-Tenant-Id": "acme", "X-Agent-Nonce": "d2"},
        ),
        mcp.call_tool(MCPRequest("agent-payments", "payments.send", {"amount": 15}, tok_pay, "d3"), tenant_id="acme"),
        openai.execute_tool_call(
            {"id": "call_1", "type": "function", "function": {"name": "payments.send", "arguments": '{"amount": 10}'}},
            agent_id="agent-payments",
            tenant_id="acme",
            capability_token=tok_pay,
            nonce="d4",
        )[1],
        anthropic.execute_tool_use(
            {"type": "tool_use", "id": "tu_1", "name": "files.read", "input": {"path": "report.txt"}},
            agent_id="agent-reader",
            tenant_id="globex",
            capability_token=tok_read,
            nonce="d5",
        )[1],
        # Denied: over ceiling.
        gw.execute(GatewayRequest("sdk", "acme", "agent-payments", "payments.send", {"amount": 900}, tok_pay, nonce="d6")),
        # Denied: cross-tenant token.
        gw.execute(GatewayRequest("sdk", "globex", "agent-payments", "payments.send", {"amount": 10}, tok_pay, nonce="d7")),
        # Denied: missing quorum.
        gw.execute(GatewayRequest("sdk", "acme", "agent-ops", "payments.send", {"amount": 5}, tok_ops, nonce="d8", require_quorum=True)),
    ]

    # Mid-execution revocation sample so Executions shows both completed and revoked.
    cap_mid = acme.sdk.issue(agent="agent-analyst", capability="payments.send", constraints={"amount_max": 50})
    tok_mid = acme.sdk.encode(cap_mid)

    def _revoke_mid(_args: dict[str, Any]) -> dict[str, Any]:
        acme.sdk.revoke(cap_mid, reason="dashboard demo mid-execution revocation")
        return {"ran": True}

    outcomes.append(
        gw.execute(
            GatewayRequest("sdk", "acme", "agent-analyst", "payments.send", {"amount": 5}, tok_mid, nonce="d9"),
            handler=_revoke_mid,
        )
    )

    records = [o.to_dict() for o in outcomes]
    return gw, records


class PlatformDashboardV40:
    """Eight-section operational dashboard projection for Agent Firewall v4.0."""

    def __init__(
        self,
        *,
        sdk: Optional[FirewallSDK] = None,
        gateway: Optional[EnforcementGateway] = None,
        configured_only: bool = False,
    ) -> None:
        self._attached_sdk = sdk
        self._attached_gateway = gateway
        self._configured_only = configured_only
        self._sdk_only = sdk is not None and gateway is None
        if self._sdk_only:
            self._attached_gateway = EnforcementGateway(tenant_sdks={"default": sdk})
        self._init_lock = threading.Lock()
        self._demo_gateway: Optional[EnforcementGateway] = None
        self._demo_outcomes: list[dict[str, Any]] = []

    def _gateway(self) -> EnforcementGateway:
        if self._attached_gateway is not None:
            return self._attached_gateway
        with self._init_lock:
            if self._demo_gateway is None:
                self._demo_gateway, self._demo_outcomes = _build_demo_gateway()
        return self._demo_gateway

    def _mode(self) -> str:
        if self._configured_only:
            return "configuration"
        if self._sdk_only:
            return "sdk"
        return "attached" if self._attached_gateway is not None else "demo"

    def overview(self) -> dict[str, Any]:
        gw = self._gateway()
        metrics = gw.metrics.summary()
        health = gateway_health(gw)
        total = metrics["total_decisions"]
        allow_rate = round((metrics["allowed"] / total) * 100.0, 1) if total else 0.0
        agents_count = len({(e.tenant_id, e.agent_id) for e in gw.events.recent(
            limit=gw.config.event_buffer_size) if e.agent_id})
        return {
            "version": "4.1.0",
            "mode": self._mode(),
            "system_status": health.status,
            "decisions": total,
            "allowed": metrics["allowed"],
            "denied": metrics["denied"],
            "allow_rate_pct": allow_rate,
            "active_agents": agents_count,
            "active_tenants": metrics["active_tenants"],
            "enforced_invariants": len(INVARIANTS),
            "authorization_origins": 1,
            "latency_ms": metrics["latency_ms"],
            "recent_events": [e.to_dict() for e in gw.events.recent(limit=12)],
        }

    def agents(self) -> dict[str, Any]:
        gw = self._gateway()
        rows: list[dict[str, Any]] = []
        for tid in gw.tenants.tenant_ids():
            boundary = gw.tenants.get(tid)
            if boundary is None:
                continue
            sdk = boundary.sdk
            caps = list(sdk.known_capabilities().values()) if hasattr(sdk, "known_capabilities") else []
            agent_caps: dict[str, list[Any]] = {}
            for cap in caps:
                agent_caps.setdefault(cap.agent_id, []).append(cap)
            seen_agents = set(boundary.config.allowed_agents) | set(agent_caps.keys())
            for agent_id in sorted(seen_agents):
                items = agent_caps.get(agent_id, [])
                revoked = sum(1 for c in items if sdk.is_effectively_revoked(c))
                aegis_states: list[str] = []
                if sdk.aegis is not None:
                    for c in items:
                        grant = sdk.aegis.grant(sdk.fingerprint(c))
                        if grant is not None:
                            aegis_states.append(grant.state.value)
                recent_events = [
                    e for e in gw.events.recent(tenant_id=tid, limit=200) if e.agent_id == agent_id
                ]
                rows.append(
                    {
                        "tenant_id": tid,
                        "agent_id": agent_id,
                        "capabilities": len(items),
                        "revoked": revoked,
                        "actions": sorted({c.capability for c in items}),
                        "aegis_states": sorted(set(aegis_states)) or ["untracked"],
                        "recent_activity": len(recent_events),
                        "last_reason": recent_events[-1].reason if recent_events else "—",
                    }
                )
        return {"mode": self._mode(), "agents": rows}

    def policies(self) -> dict[str, Any]:
        gw = self._gateway()
        if self._sdk_only:
            return {"mode": "sdk", "global_rules": [], "profiles": [], "tenants": [],
                    "rollout_status": "unavailable"}
        profiles = [p.to_dict() for p in sorted(gw.config.profiles.values(), key=lambda x: x.name)]
        tenants = [
            {
                "tenant_id": b.config.tenant_id,
                "default_profile": b.config.default_profile,
                "rules": list(b.config.rules),
                "require_witness_quorum": b.config.require_witness_quorum,
            }
            for b in sorted(gw.tenants.boundaries(), key=lambda x: x.config.tenant_id)
        ]
        return {
            "mode": self._mode(),
            "global_rules": list(gw.config.rules),
            "profiles": profiles,
            "tenants": tenants,
            "rollout_status": "validated",
        }

    def validate_policy(self, payload: Mapping[str, Any]) -> dict[str, Any]:
        """Dry-run validation of a proposed YAML or JSON gateway policy."""
        raw_yaml = payload.get("yaml")
        raw_config = payload.get("config")
        try:
            if isinstance(raw_yaml, str):
                parsed = yaml.safe_load(raw_yaml)
            elif isinstance(raw_config, Mapping):
                parsed = dict(raw_config)
            else:
                return {"valid": False, "error": "provide 'yaml' string or 'config' object"}
            if not isinstance(parsed, Mapping):
                return {"valid": False, "error": "policy document must be a mapping"}
            cfg = parse_gateway_config(parsed)
        except (yaml.YAMLError, GatewayConfigError) as exc:
            return {"valid": False, "error": str(exc)}
        return {
            "valid": True,
            "summary": {
                "version": cfg.version,
                "tenants": sorted(cfg.tenants.keys()),
                "profiles": sorted(cfg.profiles.keys()),
                "global_rules": len(cfg.rules),
            },
        }

    def executions(self) -> dict[str, Any]:
        gw = self._gateway()
        rows: list[dict[str, Any]] = []
        for tid in gw.tenants.tenant_ids():
            boundary = gw.tenants.get(tid)
            if boundary is None:
                continue
            sdk = boundary.sdk
            for lease in sdk.execution_leases.records():
                effect = sdk.effects.by_lease(lease.lease_id)
                rows.append(
                    {
                        "tenant_id": tid,
                        "lease_id": lease.lease_id,
                        "execution_id": lease.execution_id,
                        "agent_id": lease.agent_id,
                        "action": lease.action,
                        "state": lease.state.value,
                        "executed": bool(lease.executed),
                        "effect_id": effect.effect_id if effect is not None else None,
                        "effect_state": effect.state.value if effect is not None else None,
                    }
                )
        return {"mode": self._mode(), "executions": rows[-100:]}

    def witnesses(self) -> dict[str, Any]:
        gw = self._gateway()
        tenant_rows: list[dict[str, Any]] = []
        for tid in gw.tenants.tenant_ids():
            boundary = gw.tenants.get(tid)
            if boundary is None:
                continue
            sdk = boundary.sdk
            active_policy = sdk.quorum_active_policy()
            decisions = sdk.quorum_decisions()
            equivocations = sdk.quorum_equivocations()
            findings = sdk.quorum_findings()
            tenant_rows.append(
                {
                    "tenant_id": tid,
                    "quorum_required": boundary.config.require_witness_quorum or sdk.require_witness_quorum,
                    "active_policy_id": active_policy.policy_id if active_policy is not None else None,
                    "threshold": active_policy.threshold if active_policy is not None else None,
                    "witnesses": list(active_policy.witness_ids) if active_policy is not None else [],
                    "decisions_count": len(decisions),
                    "equivocations_count": len(equivocations),
                    "findings_count": len(findings),
                    "health": "degraded" if findings or equivocations else "healthy",
                }
            )
        return {"mode": self._mode(), "witness_domains": tenant_rows}

    def incidents(self) -> dict[str, Any]:
        gw = self._gateway()
        denials = [e for e in gw.events.recent(limit=200) if e.allowed is False]
        items: list[dict[str, Any]] = []
        for event in reversed(denials[-50:]):
            reason = event.reason
            severity = "high" if any(k in reason for k in ("revoked", "quorum", "tenant", "replay", "weakening")) else "medium"
            items.append(
                {
                    "incident_id": f"inc-{event.sequence}",
                    "tenant_id": event.tenant_id,
                    "agent_id": event.agent_id,
                    "transport": event.transport,
                    "action": event.action,
                    "reason": reason,
                    "severity": severity,
                    "containment": "enforced_fail_closed",
                    "status": "contained",
                    "timestamp": event.timestamp,
                }
            )
        return {"mode": self._mode(), "open_count": len(items), "incidents": items}

    def evidence(self) -> dict[str, Any]:
        gw = self._gateway()
        events = [e.to_dict() for e in gw.events.recent(limit=100)]
        canonical = json.dumps(events, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        digest = hashlib.sha256(canonical).hexdigest()
        return {
            "mode": self._mode(),
            "event_count": len(events),
            "bundle_sha256": digest,
            "verified": False,
            "events": events,
        }

    def evidence_export(self) -> dict[str, Any]:
        bundle = self.evidence()
        return {
            "format": "agent-firewall-evidence-bundle",
            "version": "4.1",
            "exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            **bundle,
        }

    def infrastructure(self) -> dict[str, Any]:
        gw = self._gateway()
        health = gateway_health(gw)
        audit = gw.events.audit
        return {
            "mode": self._mode(),
            "gateway_health": health.to_dict(),
            "storage": {
                "active_backend": audit.backend if audit else "memory",
                "ready": all(c.status == "ok" for c in health.checks if c.name == "audit_storage"),
                "migrations": dict(audit.migrations) if audit else None,
            },
            "metrics": gw.metrics.summary(),
            "telemetry": gw.telemetry.status(),
        }
