"""v3.9 Universal Enforcement Gateway."""

from __future__ import annotations

from firewall.gateway.adapters import (
    GatewayAnthropicAdapter,
    GatewayHTTPBridge,
    GatewayMCPProxy,
    GatewayOpenAIAdapter,
)
from firewall.gateway.config import (
    BUILTIN_PROFILES,
    GatewayConfig,
    GatewayConfigError,
    IsolationProfile,
    TenantConfig,
    VALID_TRANSPORTS,
    load_gateway_config,
    parse_gateway_config,
    render_demo_config,
)
from firewall.gateway.core import (
    EnforcementGateway,
    GatewayOutcome,
    GatewayRequest,
    RegisteredTool,
)
from firewall.gateway.events import SecurityEvent, SecurityEventStream
from firewall.gateway.health import (
    DoctorReport,
    HealthCheckItem,
    gateway_health,
    run_doctor,
)
from firewall.gateway.server import (
    GatewayHTTPServer,
    GatewayRequestHandler,
    build_gateway_server,
)
from firewall.gateway.tenants import TenantBoundary, TenantRegistry

__all__ = [
    "BUILTIN_PROFILES",
    "DoctorReport",
    "EnforcementGateway",
    "GatewayAnthropicAdapter",
    "GatewayConfig",
    "GatewayConfigError",
    "GatewayHTTPBridge",
    "GatewayHTTPServer",
    "GatewayMCPProxy",
    "GatewayOpenAIAdapter",
    "GatewayOutcome",
    "GatewayRequest",
    "GatewayRequestHandler",
    "HealthCheckItem",
    "IsolationProfile",
    "RegisteredTool",
    "SecurityEvent",
    "SecurityEventStream",
    "TenantBoundary",
    "TenantConfig",
    "TenantRegistry",
    "VALID_TRANSPORTS",
    "build_gateway_server",
    "gateway_health",
    "load_gateway_config",
    "parse_gateway_config",
    "render_demo_config",
    "run_doctor",
]
