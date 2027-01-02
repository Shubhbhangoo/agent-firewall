"""Central configuration, isolation profiles, and tenant specs for v3.9 gateway."""

from __future__ import annotations

import math
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Mapping, Optional

import yaml

from firewall.policy import (
    ALL_COMPOSITION_NAMES,
    COMPOSITION_OPERATORS,
    PolicyDefinitionError,
    SUPPORTED_OPERATORS,
    evaluate_policy,
)


VALID_TRANSPORTS: frozenset[str] = frozenset(
    {"http", "mcp", "openai", "anthropic", "sdk"}
)
VALID_RULE_EFFECTS: frozenset[str] = frozenset({"allow", "deny"})
_TENANT_ID_RE = re.compile(r"^[a-zA-Z0-9._-]+$")
_PROFILE_NAME_RE = re.compile(r"^[a-zA-Z0-9._-]+$")


class GatewayConfigError(ValueError):
    """Raised when a gateway configuration or profile is invalid."""


def _require_non_empty_str(value: Any, name: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise GatewayConfigError(f"{name} must be a non-empty string")
    return value.strip()


def _require_positive_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise GatewayConfigError(f"{name} must be a positive integer")
    return value


def _require_positive_float(value: Any, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise GatewayConfigError(f"{name} must be a positive number")
    result = float(value)
    if not math.isfinite(result) or result <= 0:
        raise GatewayConfigError(f"{name} must be a finite positive number")
    return result


def _as_str_frozenset(value: Any, name: str) -> frozenset[str]:
    if value is None:
        return frozenset()
    if isinstance(value, str) or not isinstance(value, (list, tuple, set, frozenset)):
        raise GatewayConfigError(f"{name} must be a list of strings")
    items: list[str] = []
    for item in value:
        items.append(_require_non_empty_str(item, f"{name} entry"))
    return frozenset(items)


def _as_str_tuple(value: Any, name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    if isinstance(value, str) or not isinstance(value, (list, tuple)):
        raise GatewayConfigError(f"{name} must be a list of strings")
    return tuple(_require_non_empty_str(item, f"{name} entry") for item in value)


def _validate_constraints_mapping(constraints: Mapping[str, Any], path: str) -> None:
    if not constraints:
        return
    comp_keys = set(constraints.keys()) & ALL_COMPOSITION_NAMES
    if comp_keys:
        unknown_comp = comp_keys - COMPOSITION_OPERATORS
        if unknown_comp:
            raise GatewayConfigError(
                f"{path} uses unsupported composition operator(s): {sorted(unknown_comp)}"
            )
        for op, operand in constraints.items():
            if op not in COMPOSITION_OPERATORS:
                raise GatewayConfigError(f"{path} mixes composition operator with key {op!r}")
            if op == "not":
                if not isinstance(operand, Mapping):
                    raise GatewayConfigError(f"{path}.not must be a mapping")
                _validate_constraints_mapping(operand, f"{path}.not")
            else:
                if not isinstance(operand, list) or not operand:
                    raise GatewayConfigError(f"{path}.{op} must be a non-empty list")
                for i, sub in enumerate(operand):
                    if not isinstance(sub, Mapping):
                        raise GatewayConfigError(f"{path}.{op}[{i}] must be a mapping")
                    _validate_constraints_mapping(sub, f"{path}.{op}[{i}]")
        return
    for key, rule in constraints.items():
        if isinstance(rule, Mapping):
            sub_comp = set(rule.keys()) & ALL_COMPOSITION_NAMES
            sub_ops = set(rule.keys()) & SUPPORTED_OPERATORS
            if sub_comp:
                _validate_constraints_mapping(rule, f"{path}.{key}")
            elif sub_ops:
                unknown_ops = set(rule.keys()) - SUPPORTED_OPERATORS
                if unknown_ops:
                    raise GatewayConfigError(
                        f"{path}.{key} uses unsupported operator(s): {sorted(unknown_ops)}"
                    )
            else:
                _validate_constraints_mapping(rule, f"{path}.{key}")


def _validate_rule(raw: Any, index: int) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise GatewayConfigError(f"rules[{index}] must be a mapping")
    action = _require_non_empty_str(raw.get("action"), f"rules[{index}].action")
    effect = _require_non_empty_str(raw.get("effect", "deny"), f"rules[{index}].effect").lower()
    if effect not in VALID_RULE_EFFECTS:
        raise GatewayConfigError(
            f"rules[{index}].effect must be one of {sorted(VALID_RULE_EFFECTS)}"
        )
    constraints_raw = raw.get("constraints", {})
    if constraints_raw is None:
        constraints_raw = {}
    if not isinstance(constraints_raw, Mapping):
        raise GatewayConfigError(f"rules[{index}].constraints must be a mapping")
    constraints = dict(constraints_raw)
    if constraints:
        _validate_constraints_mapping(constraints, f"rules[{index}].constraints")
        try:
            evaluate_policy(constraints, {})
        except PolicyDefinitionError as exc:
            raise GatewayConfigError(f"rules[{index}].constraints invalid: {exc}") from exc
    rule: dict[str, Any] = {
        "action": action,
        "effect": effect,
        "constraints": constraints,
    }
    if "reason" in raw and raw["reason"] is not None:
        rule["reason"] = _require_non_empty_str(raw["reason"], f"rules[{index}].reason")
    return rule


@dataclass(frozen=True)
class IsolationProfile:
    """Execution and enforcement isolation settings for gateway calls."""

    name: str
    max_argument_bytes: int = 65_536
    max_execution_seconds: float = 30.0
    require_nonce: bool = True
    require_execution_lease: bool = True
    require_effect_receipt: bool = False
    require_witness_quorum: bool = False
    allowed_transports: frozenset[str] = VALID_TRANSPORTS
    allowed_actions: frozenset[str] = frozenset()
    denied_actions: frozenset[str] = frozenset()
    aegis_enabled: bool = True

    def __post_init__(self) -> None:
        name = _require_non_empty_str(self.name, "profile.name")
        if not _PROFILE_NAME_RE.fullmatch(name):
            raise GatewayConfigError(f"invalid profile name: {name!r}")
        object.__setattr__(self, "name", name)
        _require_positive_int(self.max_argument_bytes, f"profile[{name}].max_argument_bytes")
        seconds = _require_positive_float(
            self.max_execution_seconds,
            f"profile[{name}].max_execution_seconds",
        )
        object.__setattr__(self, "max_execution_seconds", seconds)
        for flag in (
            "require_nonce",
            "require_execution_lease",
            "require_effect_receipt",
            "require_witness_quorum",
            "aegis_enabled",
        ):
            if not isinstance(getattr(self, flag), bool):
                raise GatewayConfigError(f"profile[{name}].{flag} must be a boolean")
        transports = frozenset(self.allowed_transports)
        if not transports:
            raise GatewayConfigError(f"profile[{name}].allowed_transports cannot be empty")
        unknown = transports - VALID_TRANSPORTS
        if unknown:
            raise GatewayConfigError(
                f"profile[{name}].allowed_transports contains unknown transports: {sorted(unknown)}"
            )
        object.__setattr__(self, "allowed_transports", transports)
        object.__setattr__(self, "allowed_actions", frozenset(self.allowed_actions))
        object.__setattr__(self, "denied_actions", frozenset(self.denied_actions))

    def is_at_least_as_strict_as(self, baseline: IsolationProfile) -> bool:
        """Return True when this profile does not weaken ``baseline``."""
        if self.max_argument_bytes > baseline.max_argument_bytes:
            return False
        if self.max_execution_seconds > baseline.max_execution_seconds:
            return False
        if baseline.require_nonce and not self.require_nonce:
            return False
        if baseline.require_execution_lease and not self.require_execution_lease:
            return False
        if baseline.require_effect_receipt and not self.require_effect_receipt:
            return False
        if baseline.require_witness_quorum and not self.require_witness_quorum:
            return False
        if baseline.aegis_enabled and not self.aegis_enabled:
            return False
        if not (self.allowed_transports <= baseline.allowed_transports):
            return False
        return True

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "max_argument_bytes": self.max_argument_bytes,
            "max_execution_seconds": self.max_execution_seconds,
            "require_nonce": self.require_nonce,
            "require_execution_lease": self.require_execution_lease,
            "require_effect_receipt": self.require_effect_receipt,
            "require_witness_quorum": self.require_witness_quorum,
            "allowed_transports": sorted(self.allowed_transports),
            "allowed_actions": sorted(self.allowed_actions),
            "denied_actions": sorted(self.denied_actions),
            "aegis_enabled": self.aegis_enabled,
        }


BUILTIN_PROFILES: dict[str, IsolationProfile] = {
    "standard": IsolationProfile(
        name="standard",
        max_argument_bytes=65_536,
        max_execution_seconds=30.0,
        require_nonce=True,
        require_execution_lease=True,
        require_effect_receipt=False,
        require_witness_quorum=False,
    ),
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
        require_nonce=True,
        require_execution_lease=True,
        require_effect_receipt=False,
        require_witness_quorum=False,
    ),
}


@dataclass(frozen=True)
class TenantConfig:
    """Isolated security boundary configuration for one tenant."""

    tenant_id: str
    trusted_issuers: tuple[str, ...] = ("trusted-issuer",)
    default_profile: str = "standard"
    allowed_agents: frozenset[str] = frozenset()
    max_delegation_depth: Optional[int] = None
    rules: tuple[dict[str, Any], ...] = ()
    require_witness_quorum: bool = False
    storage_dir: Optional[str] = None

    def __post_init__(self) -> None:
        tenant_id = _require_non_empty_str(self.tenant_id, "tenant_id")
        if not _TENANT_ID_RE.fullmatch(tenant_id):
            raise GatewayConfigError(f"invalid tenant_id: {tenant_id!r}")
        object.__setattr__(self, "tenant_id", tenant_id)
        if not self.trusted_issuers:
            raise GatewayConfigError(f"tenant[{tenant_id}].trusted_issuers cannot be empty")
        object.__setattr__(self, "trusted_issuers", tuple(self.trusted_issuers))
        object.__setattr__(
            self,
            "default_profile",
            _require_non_empty_str(self.default_profile, f"tenant[{tenant_id}].default_profile"),
        )
        object.__setattr__(self, "allowed_agents", frozenset(self.allowed_agents))
        if self.max_delegation_depth is not None:
            if (
                isinstance(self.max_delegation_depth, bool)
                or not isinstance(self.max_delegation_depth, int)
                or self.max_delegation_depth < 0
            ):
                raise GatewayConfigError(
                    f"tenant[{tenant_id}].max_delegation_depth must be a non-negative integer"
                )
        if not isinstance(self.require_witness_quorum, bool):
            raise GatewayConfigError(
                f"tenant[{tenant_id}].require_witness_quorum must be a boolean"
            )
        validated_rules = tuple(
            _validate_rule(rule, i) for i, rule in enumerate(self.rules)
        )
        object.__setattr__(self, "rules", validated_rules)

    def to_dict(self) -> dict[str, Any]:
        return {
            "tenant_id": self.tenant_id,
            "trusted_issuers": list(self.trusted_issuers),
            "default_profile": self.default_profile,
            "allowed_agents": sorted(self.allowed_agents),
            "max_delegation_depth": self.max_delegation_depth,
            "rules_count": len(self.rules),
            "require_witness_quorum": self.require_witness_quorum,
            "storage_dir": self.storage_dir,
        }


@dataclass(frozen=True)
class GatewayConfig:
    """Top-level configuration for the v3.9 Universal Enforcement Gateway."""

    version: str = "3.9"
    host: str = "127.0.0.1"
    port: int = 8440
    dashboard_port: int = 8441
    default_tenant: str = "default"
    tenants: dict[str, TenantConfig] = field(
        default_factory=lambda: {"default": TenantConfig(tenant_id="default")}
    )
    profiles: dict[str, IsolationProfile] = field(
        default_factory=lambda: dict(BUILTIN_PROFILES)
    )
    trusted_issuers: tuple[str, ...] = ("trusted-issuer",)
    rules: tuple[dict[str, Any], ...] = ()
    audit_log_path: Optional[str] = None
    event_buffer_size: int = 1000

    def __post_init__(self) -> None:
        if not self.profiles:
            raise GatewayConfigError("profiles cannot be empty")
        if not self.tenants:
            raise GatewayConfigError("tenants cannot be empty")
        if self.default_tenant not in self.tenants:
            raise GatewayConfigError(
                f"default_tenant {self.default_tenant!r} is not defined in tenants"
            )
        if isinstance(self.port, bool) or not isinstance(self.port, int) or not 0 <= self.port <= 65535:
            raise GatewayConfigError("gateway.port must be between 0 and 65535")
        if (
            isinstance(self.dashboard_port, bool)
            or not isinstance(self.dashboard_port, int)
            or not 0 <= self.dashboard_port <= 65535
        ):
            raise GatewayConfigError("gateway.dashboard_port must be between 0 and 65535")
        _require_positive_int(self.event_buffer_size, "gateway.event_buffer_size")
        for tenant_id, tenant in self.tenants.items():
            if tenant_id != tenant.tenant_id:
                raise GatewayConfigError(
                    f"tenant key {tenant_id!r} does not match tenant_id {tenant.tenant_id!r}"
                )
            if tenant.default_profile not in self.profiles:
                raise GatewayConfigError(
                    f"tenant[{tenant_id}].default_profile {tenant.default_profile!r} "
                    "is not defined in profiles"
                )
        validated_rules = tuple(
            _validate_rule(rule, i) for i, rule in enumerate(self.rules)
        )
        object.__setattr__(self, "rules", validated_rules)

    def resolve_profile(self, name: str) -> IsolationProfile:
        profile = self.profiles.get(name)
        if profile is None:
            raise GatewayConfigError(f"unknown isolation profile: {name!r}")
        return profile

    def to_dict(self) -> dict[str, Any]:
        return {
            "version": self.version,
            "host": self.host,
            "port": self.port,
            "dashboard_port": self.dashboard_port,
            "default_tenant": self.default_tenant,
            "trusted_issuers": list(self.trusted_issuers),
            "rules_count": len(self.rules),
            "audit_log_path": self.audit_log_path,
            "event_buffer_size": self.event_buffer_size,
            "profiles": {k: v.to_dict() for k, v in sorted(self.profiles.items())},
            "tenants": {k: v.to_dict() for k, v in sorted(self.tenants.items())},
        }


def _parse_profile(name: str, raw: Any) -> IsolationProfile:
    if not isinstance(raw, Mapping):
        raise GatewayConfigError(f"profiles.{name} must be a mapping")
    allowed_transports = (
        _as_str_frozenset(raw["allowed_transports"], f"profiles.{name}.allowed_transports")
        if "allowed_transports" in raw
        else VALID_TRANSPORTS
    )
    return IsolationProfile(
        name=name,
        max_argument_bytes=raw.get("max_argument_bytes", 65_536),
        max_execution_seconds=raw.get("max_execution_seconds", 30.0),
        require_nonce=raw.get("require_nonce", True),
        require_execution_lease=raw.get("require_execution_lease", True),
        require_effect_receipt=raw.get("require_effect_receipt", False),
        require_witness_quorum=raw.get("require_witness_quorum", False),
        allowed_transports=allowed_transports,
        allowed_actions=_as_str_frozenset(raw.get("allowed_actions"), f"profiles.{name}.allowed_actions"),
        denied_actions=_as_str_frozenset(raw.get("denied_actions"), f"profiles.{name}.denied_actions"),
        aegis_enabled=raw.get("aegis_enabled", True),
    )


def _parse_tenant(
    tenant_id: str,
    raw: Any,
    *,
    default_issuers: tuple[str, ...],
) -> TenantConfig:
    if not isinstance(raw, Mapping):
        raise GatewayConfigError(f"tenants.{tenant_id} must be a mapping")
    issuers = (
        _as_str_tuple(raw["trusted_issuers"], f"tenants.{tenant_id}.trusted_issuers")
        if "trusted_issuers" in raw
        else default_issuers
    )
    rules_raw = raw.get("rules", [])
    if rules_raw is None:
        rules_raw = []
    if not isinstance(rules_raw, list):
        raise GatewayConfigError(f"tenants.{tenant_id}.rules must be a list")
    return TenantConfig(
        tenant_id=tenant_id,
        trusted_issuers=issuers,
        default_profile=raw.get("default_profile", "standard"),
        allowed_agents=_as_str_frozenset(raw.get("allowed_agents"), f"tenants.{tenant_id}.allowed_agents"),
        max_delegation_depth=raw.get("max_delegation_depth"),
        rules=tuple(rules_raw),
        require_witness_quorum=raw.get("require_witness_quorum", False),
        storage_dir=raw.get("storage_dir"),
    )


def parse_gateway_config(data: Mapping[str, Any]) -> GatewayConfig:
    """Parse a v3.9 gateway config or a legacy v1.7 ``firewall.yaml`` mapping."""
    if not isinstance(data, Mapping):
        raise GatewayConfigError("configuration must be a mapping")

    raw_issuers = data.get("trusted_issuers", ["trusted-issuer"])
    trusted_issuers = _as_str_tuple(raw_issuers, "trusted_issuers")
    if not trusted_issuers:
        trusted_issuers = ("trusted-issuer",)

    raw_rules = data.get("rules", [])
    if raw_rules is None:
        raw_rules = []
    if not isinstance(raw_rules, list):
        raise GatewayConfigError("'rules' must be a list")

    gateway_section = data.get("gateway", {})
    if gateway_section is None:
        gateway_section = {}
    if not isinstance(gateway_section, Mapping):
        raise GatewayConfigError("'gateway' must be a mapping")

    profiles = dict(BUILTIN_PROFILES)
    raw_profiles = data.get("profiles", {})
    if raw_profiles is not None:
        if not isinstance(raw_profiles, Mapping):
            raise GatewayConfigError("'profiles' must be a mapping")
        for profile_name, raw_profile in raw_profiles.items():
            name = _require_non_empty_str(profile_name, "profile key")
            profiles[name] = _parse_profile(name, raw_profile)

    tenants: dict[str, TenantConfig] = {}
    raw_tenants = data.get("tenants")
    if raw_tenants is None:
        # Back-compat with v1.7 firewall.yaml (trusted_issuers + rules only).
        tenants["default"] = TenantConfig(
            tenant_id="default",
            trusted_issuers=trusted_issuers,
            default_profile="standard",
        )
    else:
        if not isinstance(raw_tenants, Mapping):
            raise GatewayConfigError("'tenants' must be a mapping")
        if not raw_tenants:
            raise GatewayConfigError("'tenants' cannot be empty")
        for tid, raw_tenant in raw_tenants.items():
            name = _require_non_empty_str(tid, "tenant key")
            tenants[name] = _parse_tenant(name, raw_tenant, default_issuers=trusted_issuers)

    default_tenant = gateway_section.get("default_tenant")
    if default_tenant is None:
        default_tenant = "default" if "default" in tenants else next(iter(tenants))

    return GatewayConfig(
        version=str(data.get("version", "3.9")),
        host=str(gateway_section.get("host", "127.0.0.1")),
        port=gateway_section.get("port", 8440),
        dashboard_port=gateway_section.get("dashboard_port", 8441),
        default_tenant=default_tenant,
        tenants=tenants,
        profiles=profiles,
        trusted_issuers=trusted_issuers,
        rules=tuple(raw_rules),
        audit_log_path=gateway_section.get("audit_log_path"),
        event_buffer_size=gateway_section.get("event_buffer_size", 1000),
    )


def load_gateway_config(path: str | Path) -> GatewayConfig:
    """Load and validate a gateway configuration YAML file."""
    target = Path(path)
    if not target.exists():
        raise GatewayConfigError(f"configuration file not found: {target}")
    try:
        raw = yaml.safe_load(target.read_text(encoding="utf-8"))
    except (OSError, yaml.YAMLError) as exc:
        raise GatewayConfigError(f"failed to read configuration: {exc}") from exc
    if not isinstance(raw, Mapping):
        raise GatewayConfigError("configuration must be a mapping")
    return parse_gateway_config(raw)


def render_demo_config() -> str:
    """Render a local demonstration configuration compatible with v1.7 and v3.9."""
    return """# Agent Firewall configuration (v3.9 Universal Enforcement Gateway)
version: "3.9"

trusted_issuers:
  - trusted-issuer

rules: []

gateway:
  host: 127.0.0.1
  port: 8440
  dashboard_port: 8441
  default_tenant: default
  event_buffer_size: 1000

profiles:
  standard:
    max_argument_bytes: 65536
    max_execution_seconds: 30
    require_nonce: true
    require_execution_lease: true
    require_effect_receipt: false
    require_witness_quorum: false
    aegis_enabled: true
  strict:
    max_argument_bytes: 32768
    max_execution_seconds: 15
    require_nonce: true
    require_execution_lease: true
    require_effect_receipt: true
    require_witness_quorum: true
    aegis_enabled: true
  sandbox:
    max_argument_bytes: 16384
    max_execution_seconds: 10
    require_nonce: true
    require_execution_lease: true
    require_effect_receipt: false
    require_witness_quorum: false
    aegis_enabled: true

tenants:
  default:
    trusted_issuers:
      - trusted-issuer
    default_profile: standard
    require_witness_quorum: false
"""
