"""Deployment health checks and `firewall doctor` diagnostics."""

from __future__ import annotations

import importlib
import sys
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Optional

from firewall.gateway.config import GatewayConfigError, load_gateway_config
from firewall.gateway.core import EnforcementGateway


@dataclass(frozen=True)
class HealthCheckItem:
    """One diagnostic or health check result."""

    name: str
    status: str  # "ok", "warn", "fail"
    detail: str
    details: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "status": self.status,
            "detail": self.detail,
            "details": dict(self.details),
        }


@dataclass(frozen=True)
class DoctorReport:
    """Aggregate report returned by ``gateway_health`` and ``run_doctor``."""

    ok: bool
    status: str  # "healthy", "degraded", "unhealthy"
    checks: tuple[HealthCheckItem, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "status": self.status,
            "checks": [item.to_dict() for item in self.checks],
        }


def _summarize(checks: list[HealthCheckItem]) -> DoctorReport:
    has_fail = any(item.status == "fail" for item in checks)
    has_warn = any(item.status == "warn" for item in checks)
    if has_fail:
        return DoctorReport(ok=False, status="unhealthy", checks=tuple(checks))
    if has_warn:
        return DoctorReport(ok=True, status="degraded", checks=tuple(checks))
    return DoctorReport(ok=True, status="healthy", checks=tuple(checks))


def gateway_health(gateway: EnforcementGateway) -> DoctorReport:
    """Inspect live readiness of an initialized EnforcementGateway."""
    checks: list[HealthCheckItem] = []
    tenant_ids = gateway.tenants.tenant_ids()
    if not tenant_ids:
        checks.append(HealthCheckItem("tenants", "fail", "no tenants registered"))
        return _summarize(checks)

    checks.append(
        HealthCheckItem(
            "tenants",
            "ok",
            f"{len(tenant_ids)} isolated tenant boundary(s) active",
            {"tenants": list(tenant_ids)},
        )
    )

    for tenant_id in tenant_ids:
        boundary = gateway.tenants.get(tenant_id)
        if boundary is None:
            continue
        sdk = boundary.sdk
        try:
            active_key = sdk.active_key()
            if active_key is None:
                checks.append(
                    HealthCheckItem(f"tenant:{tenant_id}:key", "warn", "no active signing key")
                )
            else:
                checks.append(
                    HealthCheckItem(
                        f"tenant:{tenant_id}:key",
                        "ok",
                        f"active key {active_key.key_id}",
                    )
                )
        except Exception as exc:
            checks.append(
                HealthCheckItem(
                    f"tenant:{tenant_id}:key",
                    "fail",
                    f"key check failed: {type(exc).__name__}",
                )
            )

        aegis_on = getattr(sdk, "aegis", None) is not None
        checks.append(
            HealthCheckItem(
                f"tenant:{tenant_id}:aegis",
                "ok" if aegis_on else "warn",
                "enabled" if aegis_on else "disabled",
            )
        )

        if boundary.config.require_witness_quorum:
            policy = sdk.quorum_active_policy()
            if policy is None:
                checks.append(
                    HealthCheckItem(
                        f"tenant:{tenant_id}:quorum",
                        "warn",
                        "quorum required but no active witness policy enrolled",
                    )
                )
            else:
                checks.append(
                    HealthCheckItem(
                        f"tenant:{tenant_id}:quorum",
                        "ok",
                        f"active quorum policy {policy.policy_id}",
                    )
                )

    audit = gateway.events.audit
    if audit:
        ready = audit.ready()
        checks.append(HealthCheckItem(
            "audit_storage", "ok" if ready else "fail",
            "available" if ready else "unavailable, reconcile and restart",
            {"backend": audit.backend},
        ))
    audit_errors = gateway.events.audit_errors
    checks.append(
        HealthCheckItem(
            "event_stream",
            "ok" if audit_errors == 0 else "warn",
            (
                f"healthy ({gateway.events.subscriber_count} subscriber(s))"
                if audit_errors == 0
                else f"{audit_errors} audit log write error(s)"
            ),
        )
    )
    return _summarize(checks)


def run_doctor(
    *,
    config_path: Optional[str | Path] = None,
    gateway: Optional[EnforcementGateway] = None,
) -> DoctorReport:
    """Run local environment, config, invariant, and gateway readiness checks."""
    checks: list[HealthCheckItem] = []

    py_ok = sys.version_info >= (3, 10)
    checks.append(
        HealthCheckItem(
            "python",
            "ok" if py_ok else "fail",
            f"Python {sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}",
        )
    )

    for module_name in ("yaml", "cryptography", "mcp"):
        try:
            importlib.import_module(module_name)
            checks.append(HealthCheckItem(f"dep:{module_name}", "ok", "installed"))
        except Exception as exc:
            checks.append(
                HealthCheckItem(
                    f"dep:{module_name}",
                    "fail",
                    f"missing ({type(exc).__name__})",
                )
            )

    loaded_config = None
    target_path: Optional[Path] = None
    if config_path is not None:
        target_path = Path(config_path)
    elif Path("firewall.yaml").exists():
        target_path = Path("firewall.yaml")

    if target_path is not None:
        try:
            loaded_config = load_gateway_config(target_path)
            checks.append(
                HealthCheckItem(
                    "config",
                    "ok",
                    f"loaded {target_path} ({len(loaded_config.tenants)} tenant(s), "
                    f"{len(loaded_config.profiles)} profile(s))",
                )
            )
        except GatewayConfigError as exc:
            checks.append(HealthCheckItem("config", "fail", str(exc)))
    else:
        checks.append(
            HealthCheckItem(
                "config",
                "warn",
                "no firewall.yaml found (run 'firewall init' to create one)",
            )
        )

    # Check core static and gateway invariants.
    from firewall.invariants import (
        InvariantStatus,
        check_authorization_uniqueness,
        check_control_plane_integrity,
        check_model_non_authority,
    )
    from firewall.invariants import gateway as gateway_invariants

    for check_fn in (
        check_authorization_uniqueness,
        check_control_plane_integrity,
        check_model_non_authority,
        gateway_invariants.check_transport_enforcement_equivalence,
        gateway_invariants.check_tenant_isolation_soundness,
        gateway_invariants.check_execution_gateway_integrity,
    ):
        result = check_fn()
        status = "ok" if result.status is InvariantStatus.HOLDS else "fail"
        checks.append(HealthCheckItem(f"invariant:{result.name}", status, result.reason))

    owned_gateway: Optional[EnforcementGateway] = None
    active_gateway = gateway
    if active_gateway is None and loaded_config is not None:
        owned_gateway = EnforcementGateway(loaded_config)
        active_gateway = owned_gateway

    try:
        if active_gateway is not None:
            checks.extend(gateway_health(active_gateway).checks)
    finally:
        if owned_gateway is not None:
            owned_gateway.close()

    return _summarize(checks)
