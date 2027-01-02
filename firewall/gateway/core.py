"""Core Universal Enforcement Gateway for Agent Firewall v3.9.

Every transport adapter (HTTP, MCP, OpenAI, Anthropic, custom SDK) normalizes
its input once and delegates here. Authorization decisions originate solely in
``FirewallSDK.authorize``; this module never constructs ``AuthorizationResult``
and never accesses private SDK control-plane state.
"""

from __future__ import annotations

import json
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Mapping, Optional

from firewall.capability import Capability
from firewall.effect import EffectOutcome, ReceiptKind
from firewall.gateway.config import (
    GatewayConfig,
    GatewayConfigError,
    IsolationProfile,
    VALID_TRANSPORTS,
)
from firewall.gateway.events import SecurityEventStream
from firewall.gateway.audit import AuditUnavailable
from firewall.ops.storage import StorageConfig
from firewall.gateway.tenants import TenantBoundary, TenantRegistry
from firewall.ops.metrics import PrometheusMetricsRegistry, TelemetryBridge
from firewall.policy import PolicyDefinitionError, evaluate_policy
from firewall.revocation import RevokedCapabilityError
from firewall.sdk import FirewallSDK
from firewall.tools import mark_untrusted


@dataclass(frozen=True)
class RegisteredTool:
    """A tool handler registered with the enforcement gateway."""

    action: str
    handler: Callable[..., Any]
    description: str = ""
    parameters: dict[str, Any] = field(
        default_factory=lambda: {"type": "object", "properties": {}}
    )
    effect_type: Optional[str] = None
    verifier: Optional[Callable[[Any], Any]] = None
    verifier_method: Optional[str] = None
    tenant_id: Optional[str] = None


@dataclass(frozen=True)
class GatewayRequest:
    """Transport-agnostic request handed to ``EnforcementGateway``."""

    transport: str
    tenant_id: str
    agent_id: str
    action: str
    arguments: dict[str, Any] = field(default_factory=dict)
    capability_token: Optional[str] = None
    capability: Optional[Capability] = None
    nonce: str = ""
    chain_id: Optional[str] = None
    profile: Optional[str] = None
    idempotency_key: Optional[str] = None
    effect_type: Optional[str] = None
    require_quorum: Optional[bool] = None
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class GatewayOutcome:
    """Outcome of a gateway ``evaluate`` or ``execute`` pipeline run."""

    allowed: bool
    reason: str
    status_code: int
    transport: str
    tenant_id: str
    agent_id: str
    action: str
    profile: str
    result: Any = None
    lease_id: Optional[str] = None
    execution_id: Optional[str] = None
    effect_id: Optional[str] = None
    effect_verified: bool = False
    quorum_checked: bool = False
    quorum_satisfied: Optional[bool] = None
    evidence: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "reason": self.reason,
            "status_code": self.status_code,
            "transport": self.transport,
            "tenant_id": self.tenant_id,
            "agent_id": self.agent_id,
            "action": self.action,
            "profile": self.profile,
            "result": self.result,
            "lease_id": self.lease_id,
            "execution_id": self.execution_id,
            "effect_id": self.effect_id,
            "effect_verified": self.effect_verified,
            "quorum_checked": self.quorum_checked,
            "quorum_satisfied": self.quorum_satisfied,
            "evidence": dict(self.evidence),
        }


def _status_for_reason(reason: str) -> int:
    head = reason.split(":", 1)[0]
    if head in {"expired", "not_yet_valid", "invalid_signature", "verification_error"}:
        return 401
    if head in {"missing_nonce", "nonce_required", "invalid_request"}:
        return 400
    if head == "replay_detected":
        return 409
    if head == "unknown_tool":
        return 404
    if head == "payload_too_large":
        return 413
    if head in {"replay_protection_error", "evidence_unavailable"}:
        return 503
    return 403


def _rule_matches_action(rule_action: str, action: str) -> bool:
    if rule_action == "*" or rule_action == action:
        return True
    if rule_action.endswith(".*"):
        prefix = rule_action[:-1]
        return action.startswith(prefix)
    return False


def _evaluate_central_policies(
    rules: tuple[dict[str, Any], ...],
    action: str,
    arguments: Mapping[str, Any],
) -> Optional[str]:
    """Subtractive central policy check. Returns a denial reason or ``None``."""
    for rule in rules:
        rule_action = rule.get("action", "")
        if not _rule_matches_action(rule_action, action):
            continue
        effect = rule.get("effect", "deny")
        constraints = rule.get("constraints") or {}
        if effect == "deny":
            if not constraints:
                return rule.get("reason", "policy_denied")
            try:
                verdict = evaluate_policy(constraints, arguments)
            except PolicyDefinitionError:
                return "policy_evaluation_error"
            if verdict.allowed:
                return rule.get("reason", "policy_denied")
        elif effect == "allow" and constraints:
            try:
                verdict = evaluate_policy(constraints, arguments)
            except PolicyDefinitionError:
                return "policy_evaluation_error"
            if not verdict.allowed:
                return rule.get("reason", "policy_constraint_denied")
    return None


def _serialized_size(arguments: Mapping[str, Any]) -> int:
    try:
        return len(
            json.dumps(arguments, sort_keys=True, separators=(",", ":"), default=str).encode("utf-8")
        )
    except (TypeError, ValueError, RecursionError):
        return -1


def _capability_tenant_constraint(capability: Capability) -> Optional[str]:
    constraints = getattr(capability, "constraints", None)
    if not isinstance(constraints, Mapping):
        return None
    for key in ("tenant_id", "tenant"):
        value = constraints.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return None


def _call_handler(handler: Callable[..., Any], arguments: dict[str, Any]) -> Any:
    """Invoke a tool handler once with a copy of the validated arguments."""
    return handler(dict(arguments))


class EnforcementGateway:
    """Single enforcement pipeline shared by HTTP, MCP, OpenAI, Anthropic, and SDK."""

    def __init__(
        self,
        config: Optional[GatewayConfig] = None,
        *,
        tenant_sdks: Optional[Mapping[str, FirewallSDK]] = None,
        storage: Optional[StorageConfig] = None,
    ) -> None:
        self.config = config or GatewayConfig()
        self.tenants = TenantRegistry()
        self.metrics = PrometheusMetricsRegistry()
        self.telemetry = TelemetryBridge(record_local=True)
        self._lock = threading.RLock()
        self._tools: dict[tuple[Optional[str], str], RegisteredTool] = {}
        self._quorum_verifier: Optional[Callable[[TenantBoundary, GatewayRequest], tuple[bool, str]]] = None

        provided_sdks = dict(tenant_sdks or {})
        for tenant_id, tenant_cfg in self.config.tenants.items():
            profile = self.config.resolve_profile(tenant_cfg.default_profile)
            self.tenants.register(
                tenant_cfg,
                profile=profile,
                sdk=provided_sdks.get(tenant_id),
            )
        self.metrics.set_active_tenants(len(self.tenants.tenant_ids()))
        try:
            self.events = SecurityEventStream(
                buffer_size=self.config.event_buffer_size,
                audit_log_path=self.config.audit_log_path,
                storage=storage,
            )
        except Exception:
            self.tenants.close()
            raise

    @classmethod
    def from_config(
        cls,
        config: GatewayConfig,
        *,
        tenant_sdks: Optional[Mapping[str, FirewallSDK]] = None,
    ) -> EnforcementGateway:
        return cls(config=config, tenant_sdks=tenant_sdks)

    def close(self) -> None:
        try:
            self.tenants.close()
        finally:
            self.events.close()

    def __enter__(self) -> EnforcementGateway:
        return self

    def __exit__(self, *_: Any) -> None:
        self.close()

    # -- Registration --------------------------------------------------

    def register_tool(
        self,
        action: str,
        handler: Callable[..., Any],
        *,
        description: str = "",
        parameters: Optional[dict[str, Any]] = None,
        effect_type: Optional[str] = None,
        verifier: Optional[Callable[[Any], Any]] = None,
        verifier_method: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> RegisteredTool:
        if not isinstance(action, str) or not action.strip():
            raise ValueError("action must be a non-empty string")
        if not callable(handler):
            raise TypeError("handler must be callable")
        if tenant_id is not None and self.tenants.get(tenant_id) is None:
            raise ValueError(f"unknown tenant: {tenant_id!r}")
        tool = RegisteredTool(
            action=action.strip(),
            handler=handler,
            description=description,
            parameters=dict(parameters) if parameters is not None else {"type": "object", "properties": {}},
            effect_type=effect_type,
            verifier=verifier,
            verifier_method=verifier_method,
            tenant_id=tenant_id,
        )
        with self._lock:
            self._tools[(tenant_id, tool.action)] = tool
        return tool

    def list_tools(self, *, tenant_id: Optional[str] = None) -> list[RegisteredTool]:
        with self._lock:
            if tenant_id is None:
                return list(self._tools.values())
            result: dict[str, RegisteredTool] = {}
            for (scope, action), tool in self._tools.items():
                if scope is None:
                    result.setdefault(action, tool)
            for (scope, action), tool in self._tools.items():
                if scope == tenant_id:
                    result[action] = tool
            return list(result.values())

    def get_tool(self, action: str, *, tenant_id: str) -> Optional[RegisteredTool]:
        with self._lock:
            return self._tools.get((tenant_id, action)) or self._tools.get((None, action))

    def set_quorum_verifier(
        self,
        verifier: Optional[Callable[[TenantBoundary, GatewayRequest], tuple[bool, str]]],
    ) -> None:
        """Install an optional quorum checker consulted before handler execution."""
        with self._lock:
            self._quorum_verifier = verifier

    # -- Internal helpers ----------------------------------------------

    def _deny(
        self,
        request: GatewayRequest,
        reason: str,
        *,
        status_code: Optional[int] = None,
        profile_name: str = "standard",
        lease_id: Optional[str] = None,
        execution_id: Optional[str] = None,
        effect_id: Optional[str] = None,
        quorum_checked: bool = False,
        quorum_satisfied: Optional[bool] = None,
        evidence: Optional[dict[str, Any]] = None,
    ) -> GatewayOutcome:
        code = status_code if status_code is not None else _status_for_reason(reason)
        self.events.emit(
            "gateway.denied",
            tenant_id=request.tenant_id or "",
            agent_id=request.agent_id or "",
            transport=request.transport or "",
            action=request.action or "",
            allowed=False,
            reason=reason,
            execution_id=execution_id,
            lease_id=lease_id,
            details={"status_code": code, "profile": profile_name},
        )
        return GatewayOutcome(
            allowed=False,
            reason=reason,
            status_code=code,
            transport=request.transport,
            tenant_id=request.tenant_id,
            agent_id=request.agent_id,
            action=request.action,
            profile=profile_name,
            lease_id=lease_id,
            execution_id=execution_id,
            effect_id=effect_id,
            quorum_checked=quorum_checked,
            quorum_satisfied=quorum_satisfied,
            evidence=evidence or {},
        )

    def _preflight(
        self,
        request: GatewayRequest,
    ) -> tuple[Optional[TenantBoundary], Optional[IsolationProfile], Optional[Capability], dict[str, Any], Optional[GatewayOutcome]]:
        """Run stages 1-4: shape, tenant, profile, capability, and central policy."""
        if not isinstance(request, GatewayRequest):
            raise TypeError("request must be a GatewayRequest")

        if request.transport not in VALID_TRANSPORTS:
            return None, None, None, {}, self._deny(
                request, "invalid_transport", status_code=400
            )
        if not isinstance(request.tenant_id, str) or not request.tenant_id.strip():
            return None, None, None, {}, self._deny(
                request, "invalid_tenant", status_code=400
            )
        if not isinstance(request.agent_id, str) or not request.agent_id.strip():
            return None, None, None, {}, self._deny(
                request, "invalid_agent", status_code=400
            )
        if not isinstance(request.action, str) or not request.action.strip():
            return None, None, None, {}, self._deny(
                request, "invalid_action", status_code=400
            )
        if not isinstance(request.arguments, Mapping):
            return None, None, None, {}, self._deny(
                request, "invalid_request", status_code=400
            )

        # Snapshot arguments once into a plain dict so mutable mappings cannot TOCTOU.
        args_copy = dict(request.arguments)

        # Stage 2: tenant boundary and per-agent allowlist.
        boundary = self.tenants.get(request.tenant_id)
        if boundary is None:
            return None, None, None, args_copy, self._deny(
                request, "unknown_tenant", status_code=403
            )

        baseline_profile = self.config.resolve_profile(boundary.config.default_profile)
        if request.profile is not None:
            try:
                profile = self.config.resolve_profile(request.profile)
            except GatewayConfigError:
                return boundary, baseline_profile, None, args_copy, self._deny(
                    request, "unknown_profile", status_code=400, profile_name=request.profile
                )
            if not profile.is_at_least_as_strict_as(baseline_profile):
                return boundary, baseline_profile, None, args_copy, self._deny(
                    request,
                    "profile_weakening_denied",
                    status_code=403,
                    profile_name=profile.name,
                )
        else:
            profile = baseline_profile

        if request.transport not in profile.allowed_transports:
            return boundary, profile, None, args_copy, self._deny(
                request,
                "transport_not_allowed",
                status_code=403,
                profile_name=profile.name,
            )

        arg_bytes = _serialized_size(args_copy)
        if arg_bytes < 0:
            return boundary, profile, None, args_copy, self._deny(
                request, "invalid_request", status_code=400, profile_name=profile.name
            )
        if arg_bytes > profile.max_argument_bytes:
            return boundary, profile, None, args_copy, self._deny(
                request,
                "payload_too_large",
                status_code=413,
                profile_name=profile.name,
            )

        if (
            boundary.config.allowed_agents
            and request.agent_id not in boundary.config.allowed_agents
        ):
            return boundary, profile, None, args_copy, self._deny(
                request,
                "agent_not_in_tenant",
                status_code=403,
                profile_name=profile.name,
            )

        # Stage 3: decode and cryptographically verify capability inside this tenant's SDK.
        capability = self._resolve_capability(boundary, request)
        if isinstance(capability, tuple):
            reason, status_code = capability
            return boundary, profile, None, args_copy, self._deny(
                request, reason, status_code=status_code, profile_name=profile.name
            )

        if capability.agent_id != request.agent_id:
            return boundary, profile, None, args_copy, self._deny(
                request,
                "agent_mismatch",
                status_code=403,
                profile_name=profile.name,
            )

        cap_tenant = _capability_tenant_constraint(capability)
        if cap_tenant is not None and cap_tenant != request.tenant_id:
            return boundary, profile, None, args_copy, self._deny(
                request,
                "tenant_mismatch",
                status_code=403,
                profile_name=profile.name,
            )

        # Stage 4: isolation profile action filters + central subtractive policies.
        if any(_rule_matches_action(pat, request.action) for pat in profile.denied_actions):
            return boundary, profile, capability, args_copy, self._deny(
                request,
                "profile_action_denied",
                status_code=403,
                profile_name=profile.name,
            )
        if profile.allowed_actions and not any(
            _rule_matches_action(pat, request.action) for pat in profile.allowed_actions
        ):
            return boundary, profile, capability, args_copy, self._deny(
                request,
                "profile_action_not_allowed",
                status_code=403,
                profile_name=profile.name,
            )

        policy_denial = _evaluate_central_policies(
            self.config.rules + boundary.config.rules,
            request.action,
            args_copy,
        )
        if policy_denial is not None:
            return boundary, profile, capability, args_copy, self._deny(
                request, policy_denial, status_code=403, profile_name=profile.name
            )

        return boundary, profile, capability, args_copy, None

    @staticmethod
    def _resolve_capability(
        boundary: TenantBoundary,
        request: GatewayRequest,
    ) -> Capability | tuple[str, int]:
        sdk = boundary.sdk
        token = request.capability_token
        cap_obj = request.capability

        if token is None and cap_obj is None:
            return ("missing_capability", 401)

        if token is not None:
            if not isinstance(token, str) or not token.strip():
                return ("invalid_capability", 401)
            try:
                decoded = sdk.decode_verified(token)
            except RevokedCapabilityError:
                return ("capability_revoked", 403)
            except Exception:
                return ("invalid_capability", 401)
            if cap_obj is not None:
                if not isinstance(cap_obj, Capability):
                    return ("invalid_capability", 401)
                if sdk.fingerprint(decoded) != sdk.fingerprint(cap_obj):
                    return ("capability_mismatch", 401)
            return decoded

        if not isinstance(cap_obj, Capability):
            return ("invalid_capability", 401)
        try:
            encoded = sdk.encode(cap_obj)
            return sdk.decode_verified(encoded)
        except RevokedCapabilityError:
            return ("capability_revoked", 403)
        except Exception:
            return ("invalid_capability", 401)

    def _check_replay(
        self,
        boundary: TenantBoundary,
        capability: Capability,
        request: GatewayRequest,
    ) -> Optional[tuple[str, int]]:
        if not request.nonce:
            return ("nonce_required", 400)
        try:
            consumed = boundary.sdk.consume_nonce(
                request.agent_id,
                capability,
                request.nonce,
            )
        except Exception:
            return ("replay_protection_error", 503)
        if not consumed:
            return ("replay_detected", 409)
        return None

    def _check_quorum(
        self,
        boundary: TenantBoundary,
        request: GatewayRequest,
    ) -> tuple[bool, str]:
        with self._lock:
            verifier = self._quorum_verifier
        if verifier is not None:
            try:
                ok, reason = verifier(boundary, request)
                return bool(ok), str(reason)
            except Exception as exc:
                return False, f"witness_quorum_error:{type(exc).__name__}"

        sdk = boundary.sdk
        try:
            policy = sdk.quorum_active_policy()
        except Exception:
            return False, "witness_quorum_unavailable"
        if policy is None:
            return False, "witness_quorum_unsatisfied"

        try:
            findings = sdk.quorum_findings()
        except Exception:
            return False, "witness_quorum_unavailable"
        if findings:
            return False, "witness_quorum_findings"

        try:
            decisions = sdk.quorum_decisions()
        except Exception:
            return False, "witness_quorum_unavailable"
        if any(
            decision.satisfied and decision.policy_id == policy.policy_id
            for decision in decisions
        ):
            return True, "quorum_confirmed"
        return False, "witness_quorum_unsatisfied"

    # -- Public pipeline -----------------------------------------------

    def evaluate(self, request: GatewayRequest) -> GatewayOutcome:
        """Authorize a request without running a tool handler (stages 1-6)."""
        started = time.perf_counter()
        attrs = {
            "transport": getattr(request, "transport", ""),
            "tenant_id": getattr(request, "tenant_id", ""),
            "agent_id": getattr(request, "agent_id", ""),
            "action": getattr(request, "action", ""),
        }
        with self.telemetry.span("gateway.evaluate", attrs):
            outcome = self._evaluate_impl(request)
        self.metrics.record_decision(
            transport=outcome.transport,
            tenant_id=outcome.tenant_id,
            allowed=outcome.allowed,
            reason=outcome.reason,
            latency_seconds=time.perf_counter() - started,
        )
        return outcome

    def _evaluate_impl(self, request: GatewayRequest) -> GatewayOutcome:
        boundary, profile, capability, args_copy, denial = self._preflight(request)
        if denial is not None or boundary is None or profile is None or capability is None:
            assert denial is not None
            return denial

        result = boundary.sdk.authorize(
            capability,
            request.action,
            args_copy,
            refusal_scope="request",
            chain_id=request.chain_id,
        )
        if not result.allowed:
            return self._deny(
                request,
                result.reason,
                profile_name=profile.name,
            )

        if profile.require_nonce:
            replay_err = self._check_replay(boundary, capability, request)
            if replay_err is not None:
                return self._deny(
                    request,
                    replay_err[0],
                    status_code=replay_err[1],
                    profile_name=profile.name,
                )

        self.events.emit(
            "gateway.authorized",
            tenant_id=request.tenant_id,
            agent_id=request.agent_id,
            transport=request.transport,
            action=request.action,
            allowed=True,
            reason=result.reason,
            details={"profile": profile.name},
        )
        return GatewayOutcome(
            allowed=True,
            reason=result.reason,
            status_code=200,
            transport=request.transport,
            tenant_id=request.tenant_id,
            agent_id=request.agent_id,
            action=request.action,
            profile=profile.name,
            evidence={"capability_fingerprint": boundary.sdk.fingerprint(capability)},
        )

    def execute(
        self,
        request: GatewayRequest,
        handler: Optional[Callable[..., Any]] = None,
        *,
        verifier: Optional[Callable[[Any], Any]] = None,
        verifier_method: Optional[str] = None,
    ) -> GatewayOutcome:
        """Run the full 10-stage Universal Enforcement Gateway pipeline."""
        started = time.perf_counter()
        attrs = {
            "transport": getattr(request, "transport", ""),
            "tenant_id": getattr(request, "tenant_id", ""),
            "agent_id": getattr(request, "agent_id", ""),
            "action": getattr(request, "action", ""),
        }
        with self.telemetry.span("gateway.execute", attrs):
            outcome = self._execute_impl(
                request,
                handler=handler,
                verifier=verifier,
                verifier_method=verifier_method,
            )
        self.metrics.record_decision(
            transport=outcome.transport,
            tenant_id=outcome.tenant_id,
            allowed=outcome.allowed,
            reason=outcome.reason,
            latency_seconds=time.perf_counter() - started,
        )
        return outcome

    def _execute_impl(
        self,
        request: GatewayRequest,
        handler: Optional[Callable[..., Any]] = None,
        *,
        verifier: Optional[Callable[[Any], Any]] = None,
        verifier_method: Optional[str] = None,
    ) -> GatewayOutcome:
        boundary, profile, capability, args_copy, denial = self._preflight(request)
        if denial is not None or boundary is None or profile is None or capability is None:
            assert denial is not None
            return denial

        sdk = boundary.sdk

        # Stage 5: canonical authorization + execution lease.
        issued = sdk.authorize_execution(
            capability,
            request.action,
            args_copy,
            refusal_scope="request",
            chain_id=request.chain_id,
            ttl=profile.max_execution_seconds,
        )
        if not issued.allowed or issued.lease is None:
            return self._deny(
                request,
                issued.reason,
                profile_name=profile.name,
            )

        lease = issued.lease
        lease_id = lease.lease_id

        # Stage 6: replay protection (only after authorization succeeds).
        if profile.require_nonce:
            replay_err = self._check_replay(boundary, capability, request)
            if replay_err is not None:
                sdk.abort_execution(lease, reason=replay_err[0])
                return self._deny(
                    request,
                    replay_err[0],
                    status_code=replay_err[1],
                    profile_name=profile.name,
                    lease_id=lease_id,
                )

        # Stage 7: reserve and start execution continuity.
        execution_id = f"gw-{uuid.uuid4().hex[:16]}"
        reserved = sdk.reserve_execution(
            lease,
            capability,
            request.action,
            args_copy,
            execution_id=execution_id,
        )
        if not reserved.allowed or reserved.lease is None:
            sdk.abort_execution(lease, reason=reserved.reason)
            return self._deny(
                request,
                reserved.reason,
                status_code=403,
                profile_name=profile.name,
                lease_id=lease_id,
                execution_id=execution_id,
            )

        started = sdk.start_execution(
            reserved.lease,
            capability,
            request.action,
            args_copy,
        )
        if not started.allowed or started.lease is None:
            sdk.abort_execution(reserved.lease, reason=started.reason)
            return self._deny(
                request,
                started.reason,
                status_code=403,
                profile_name=profile.name,
                lease_id=lease_id,
                execution_id=execution_id,
            )

        active_lease = started.lease

        # Stage 8: witness quorum check before side-effect execution.
        quorum_required = bool(
            request.require_quorum
            or profile.require_witness_quorum
            or boundary.config.require_witness_quorum
        )
        quorum_checked = False
        quorum_satisfied: Optional[bool] = None
        if quorum_required:
            quorum_checked = True
            ok, q_reason = self._check_quorum(boundary, request)
            quorum_satisfied = ok
            self.events.emit(
                "gateway.quorum.checked",
                tenant_id=request.tenant_id,
                agent_id=request.agent_id,
                transport=request.transport,
                action=request.action,
                allowed=ok,
                reason=q_reason,
                execution_id=execution_id,
                lease_id=lease_id,
            )
            if not ok:
                sdk.abort_execution(active_lease, reason=q_reason)
                return self._deny(
                    request,
                    q_reason,
                    status_code=403,
                    profile_name=profile.name,
                    lease_id=lease_id,
                    execution_id=execution_id,
                    quorum_checked=True,
                    quorum_satisfied=False,
                )

        # Resolve tool handler (explicit argument or registered tool).
        tool = self.get_tool(request.action, tenant_id=request.tenant_id)
        chosen_handler = handler if handler is not None else (tool.handler if tool is not None else None)
        if chosen_handler is None:
            sdk.abort_execution(active_lease, reason="unknown_tool")
            return self._deny(
                request,
                "unknown_tool",
                status_code=404,
                profile_name=profile.name,
                lease_id=lease_id,
                execution_id=execution_id,
                quorum_checked=quorum_checked,
                quorum_satisfied=quorum_satisfied,
            )

        chosen_verifier = verifier if verifier is not None else (tool.verifier if tool is not None else None)
        chosen_method = verifier_method or (tool.verifier_method if tool is not None else None)
        effect_type = request.effect_type or (tool.effect_type if tool is not None else None)
        if effect_type is None and profile.require_effect_receipt:
            effect_type = f"gateway.{request.action}"
        idempotency_key = request.idempotency_key or execution_id
        effect_payload = {
            "action": request.action,
            "tenant_id": request.tenant_id,
            "agent_id": request.agent_id,
            "arguments": args_copy,
        }
        effect_id: Optional[str] = None

        # Persist intent before any effect attempt, including tools without receipts.
        if self.events.audit:
            try:
                self.events.emit(
                    "gateway.execution.intent", tenant_id=request.tenant_id,
                    agent_id=request.agent_id, transport=request.transport,
                    action=request.action, allowed=None, reason="pending",
                    execution_id=execution_id, lease_id=lease_id,
                )
            except AuditUnavailable:
                sdk.abort_execution(active_lease, reason="audit_unavailable")
                raise

        # Stage 9: prepare + attempt side effect before running handler.
        if effect_type is not None:
            prepared = sdk.prepare_effect(
                active_lease,
                capability,
                request.action,
                args_copy,
                effect=effect_payload,
                effect_type=effect_type,
                idempotency_key=idempotency_key,
            )
            if not prepared.allowed:
                sdk.abort_execution(active_lease, reason=prepared.reason)
                return self._deny(
                    request,
                    prepared.reason,
                    status_code=403,
                    profile_name=profile.name,
                    lease_id=lease_id,
                    execution_id=execution_id,
                    quorum_checked=quorum_checked,
                    quorum_satisfied=quorum_satisfied,
                )
            attempted = sdk.attempt_effect(
                active_lease,
                capability,
                request.action,
                args_copy,
                effect=effect_payload,
                effect_type=effect_type,
                idempotency_key=idempotency_key,
            )
            if not attempted.allowed:
                sdk.abort_execution(active_lease, reason=attempted.reason)
                return self._deny(
                    request,
                    attempted.reason,
                    status_code=403,
                    profile_name=profile.name,
                    lease_id=lease_id,
                    execution_id=execution_id,
                    quorum_checked=quorum_checked,
                    quorum_satisfied=quorum_satisfied,
                )
            effect_id = attempted.effect.effect_id if attempted.effect is not None else None

        # Invoke protected tool call exactly once.
        try:
            raw_output = _call_handler(chosen_handler, args_copy)
        except Exception as exc:
            error_reason = f"handler_error:{type(exc).__name__}"
            if effect_type is not None:
                sdk.record_effect_receipt(
                    active_lease,
                    capability,
                    request.action,
                    args_copy,
                    effect=effect_payload,
                    effect_type=effect_type,
                    idempotency_key=idempotency_key,
                    observed_outcome=EffectOutcome.FAILED,
                    evidence_kind=ReceiptKind.HANDLER_OBSERVATION,
                    note=error_reason,
                )
            sdk.abort_execution(active_lease, reason=error_reason)
            self.events.emit(
                "gateway.execution.aborted",
                tenant_id=request.tenant_id,
                agent_id=request.agent_id,
                transport=request.transport,
                action=request.action,
                allowed=False,
                reason=error_reason,
                execution_id=execution_id,
                lease_id=lease_id,
                details={"effect_id": effect_id, "profile": profile.name},
            )
            return GatewayOutcome(
                allowed=False,
                reason=error_reason,
                status_code=500,
                transport=request.transport,
                tenant_id=request.tenant_id,
                agent_id=request.agent_id,
                action=request.action,
                profile=profile.name,
                lease_id=lease_id,
                execution_id=execution_id,
                effect_id=effect_id,
                quorum_checked=quorum_checked,
                quorum_satisfied=quorum_satisfied,
            )

        tagged_output = mark_untrusted(raw_output, tool=request.action)

        # Stage 10: receipt, verification, commit, and execution completion.
        effect_verified = False
        if effect_type is not None:
            evidence_kind = (
                ReceiptKind.PROVIDER_EVIDENCE
                if chosen_verifier is not None
                else ReceiptKind.HANDLER_OBSERVATION
            )
            receipt = sdk.record_effect_receipt(
                active_lease,
                capability,
                request.action,
                args_copy,
                effect=effect_payload,
                effect_type=effect_type,
                idempotency_key=idempotency_key,
                observed_outcome=EffectOutcome.SUCCEEDED,
                evidence_kind=evidence_kind,
                external_request_id=execution_id,
                provider="gateway" if chosen_verifier is not None else None,
            )
            if receipt.effect is not None:
                effect_id = receipt.effect.effect_id
            if not receipt.allowed:
                return self._deny(
                    request,
                    receipt.reason,
                    status_code=403,
                    profile_name=profile.name,
                    lease_id=lease_id,
                    execution_id=execution_id,
                    effect_id=effect_id,
                    quorum_checked=quorum_checked,
                    quorum_satisfied=quorum_satisfied,
                )

            commit_kwargs: dict[str, Any] = {
                "effect": effect_payload,
                "effect_type": effect_type,
                "idempotency_key": idempotency_key,
            }
            if chosen_verifier is not None:
                commit_kwargs["verifier"] = chosen_verifier
                commit_kwargs["method"] = chosen_method or "gateway-verifier"

            committed = sdk.commit_effect(
                active_lease,
                capability,
                request.action,
                args_copy,
                **commit_kwargs,
            )
            if not committed.allowed:
                return self._deny(
                    request,
                    committed.reason,
                    status_code=403,
                    profile_name=profile.name,
                    lease_id=lease_id,
                    execution_id=execution_id,
                    effect_id=effect_id,
                    quorum_checked=quorum_checked,
                    quorum_satisfied=quorum_satisfied,
                )
            effect_verified = True
            self.events.emit(
                "gateway.effect.verified",
                tenant_id=request.tenant_id,
                agent_id=request.agent_id,
                transport=request.transport,
                action=request.action,
                allowed=True,
                reason="effect_verified",
                execution_id=execution_id,
                lease_id=lease_id,
                details={"effect_id": effect_id, "effect_type": effect_type},
            )
        else:
            completed = sdk.complete_execution(
                active_lease,
                capability,
                request.action,
                args_copy,
            )
            if not completed.allowed:
                return self._deny(
                    request,
                    completed.reason,
                    status_code=403,
                    profile_name=profile.name,
                    lease_id=lease_id,
                    execution_id=execution_id,
                    quorum_checked=quorum_checked,
                    quorum_satisfied=quorum_satisfied,
                )

        evidence = {
            "capability_fingerprint": sdk.fingerprint(capability),
            "execution_id": execution_id,
            "lease_id": lease_id,
            "effect_id": effect_id,
            "effect_verified": effect_verified,
            "quorum_checked": quorum_checked,
            "quorum_satisfied": quorum_satisfied,
        }
        self.events.emit(
            "gateway.execution.completed",
            tenant_id=request.tenant_id,
            agent_id=request.agent_id,
            transport=request.transport,
            action=request.action,
            allowed=True,
            reason="authorized",
            execution_id=execution_id,
            lease_id=lease_id,
            details={"effect_id": effect_id, "profile": profile.name, "effect_verified": effect_verified},
        )
        return GatewayOutcome(
            allowed=True,
            reason="authorized",
            status_code=200,
            transport=request.transport,
            tenant_id=request.tenant_id,
            agent_id=request.agent_id,
            action=request.action,
            profile=profile.name,
            result=tagged_output,
            lease_id=lease_id,
            execution_id=execution_id,
            effect_id=effect_id,
            effect_verified=effect_verified,
            quorum_checked=quorum_checked,
            quorum_satisfied=quorum_satisfied,
            evidence=evidence,
        )
