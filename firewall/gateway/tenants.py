"""Per-tenant security boundaries with isolated FirewallSDK instances."""

from __future__ import annotations

import threading
from dataclasses import dataclass
from typing import Optional

from firewall.gateway.config import IsolationProfile, TenantConfig
from firewall.sdk import FirewallSDK


@dataclass(frozen=True)
class TenantBoundary:
    """An isolated tenant: dedicated SDK, keypair, and policy boundary."""

    config: TenantConfig
    sdk: FirewallSDK
    default_key_id: str
    owns_sdk: bool = True

    def close(self) -> None:
        if not self.owns_sdk:
            return
        try:
            self.sdk.close()
        except Exception:  # noqa: BLE001 - best-effort teardown
            pass


class TenantRegistry:
    """Thread-safe registry mapping tenant_id to isolated TenantBoundary objects."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._tenants: dict[str, TenantBoundary] = {}

    def register(
        self,
        config: TenantConfig,
        *,
        profile: IsolationProfile,
        sdk: Optional[FirewallSDK] = None,
    ) -> TenantBoundary:
        """Register a tenant boundary. Never shares an SDK across tenants."""
        key_id = f"tenant-{config.tenant_id}-key"
        owns_sdk = sdk is None
        if sdk is None:
            sdk = FirewallSDK(
                trusted_issuers=set(config.trusted_issuers),
                aegis_enabled=profile.aegis_enabled,
                max_delegation_depth=config.max_delegation_depth,
            )
            sdk.generate_key(key_id)
        else:
            if not isinstance(sdk, FirewallSDK):
                raise TypeError("sdk must be a FirewallSDK")

        with self._lock:
            if config.tenant_id in self._tenants:
                raise ValueError(f"tenant {config.tenant_id!r} is already registered")
            for existing_id, existing in self._tenants.items():
                if existing.sdk is sdk:
                    raise ValueError(
                        f"tenant {config.tenant_id!r} cannot share a FirewallSDK "
                        f"with tenant {existing_id!r}"
                    )
            boundary = TenantBoundary(
                config=config,
                sdk=sdk,
                default_key_id=key_id,
                owns_sdk=owns_sdk,
            )
            self._tenants[config.tenant_id] = boundary
            return boundary

    def get(self, tenant_id: str) -> Optional[TenantBoundary]:
        """Look up a tenant strictly by id. Never falls back to default."""
        if not isinstance(tenant_id, str) or not tenant_id:
            return None
        with self._lock:
            return self._tenants.get(tenant_id)

    def tenant_ids(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(sorted(self._tenants.keys()))

    def boundaries(self) -> tuple[TenantBoundary, ...]:
        with self._lock:
            return tuple(self._tenants.values())

    def close(self) -> None:
        with self._lock:
            items = list(self._tenants.values())
            self._tenants.clear()
        for boundary in items:
            boundary.close()
