"""Thin transport adapters normalizing requests into EnforcementGateway."""

from __future__ import annotations

import json
from typing import Any, Callable, Mapping, Optional

from firewall.capability import Capability
from firewall.gateway.core import EnforcementGateway, GatewayOutcome, GatewayRequest
from firewall.http import HTTPFirewall
from firewall.mcp import MCPRequest


def _get_header(headers: Mapping[str, str], name: str) -> Optional[str]:
    target = name.lower()
    for key, value in headers.items():
        if str(key).lower() == target and isinstance(value, str):
            return value
    return None


def _bearer_token(headers: Mapping[str, str]) -> Optional[str]:
    raw = _get_header(headers, "Authorization")
    if not raw:
        return None
    return raw[7:].strip() if raw.startswith("Bearer ") else raw.strip()


def _serialize_content(value: Any) -> str:
    if isinstance(value, str):
        return value
    return json.dumps(value, sort_keys=True, default=str)


class GatewayMCPProxy:
    """MCP tool proxy and JSON-RPC 2.0 handler backed by EnforcementGateway."""

    def __init__(self, gateway: EnforcementGateway) -> None:
        if not isinstance(gateway, EnforcementGateway):
            raise TypeError("gateway must be an EnforcementGateway")
        self.gateway = gateway

    def register_tool(
        self,
        name: str,
        handler: Callable[..., Any],
        *,
        description: str = "",
        input_schema: Optional[dict[str, Any]] = None,
        effect_type: Optional[str] = None,
        verifier: Optional[Callable[[Any], Any]] = None,
        verifier_method: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> None:
        self.gateway.register_tool(
            name,
            handler,
            description=description,
            parameters=input_schema,
            effect_type=effect_type,
            verifier=verifier,
            verifier_method=verifier_method,
            tenant_id=tenant_id,
        )

    def list_tools(self, *, tenant_id: Optional[str] = None) -> list[dict[str, Any]]:
        return [
            {
                "name": tool.action,
                "description": tool.description,
                "inputSchema": dict(tool.parameters),
            }
            for tool in self.gateway.list_tools(tenant_id=tenant_id)
        ]

    def call_tool(
        self,
        request: MCPRequest,
        *,
        tenant_id: Optional[str] = None,
        profile: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        effect_type: Optional[str] = None,
        require_quorum: Optional[bool] = None,
        handler: Optional[Callable[..., Any]] = None,
    ) -> GatewayOutcome:
        if not isinstance(request, MCPRequest):
            raise TypeError("request must be an MCPRequest")
        gw_request = GatewayRequest(
            transport="mcp",
            tenant_id=tenant_id or self.gateway.config.default_tenant,
            agent_id=request.agent,
            action=request.tool,
            arguments=dict(request.arguments) if isinstance(request.arguments, Mapping) else {},
            capability_token=request.capability_token,
            nonce=request.nonce,
            chain_id=request.chain_id,
            profile=profile,
            idempotency_key=idempotency_key,
            effect_type=effect_type,
            require_quorum=require_quorum,
        )
        return self.gateway.execute(gw_request, handler=handler)

    def handle_jsonrpc(
        self,
        payload: Mapping[str, Any],
        *,
        headers: Optional[Mapping[str, str]] = None,
    ) -> dict[str, Any]:
        """Handle an MCP JSON-RPC 2.0 request (``tools/list`` or ``tools/call``)."""
        hdrs = headers or {}
        req_id = payload.get("id") if isinstance(payload, Mapping) else None
        if not isinstance(payload, Mapping) or payload.get("jsonrpc") != "2.0":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32600, "message": "invalid JSON-RPC 2.0 request"},
            }
        method = payload.get("method")
        params = payload.get("params") or {}
        if not isinstance(params, Mapping):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "params must be an object"},
            }

        tenant_id = _get_header(hdrs, "X-Tenant-Id") or self.gateway.config.default_tenant
        if method == "tools/list":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {"tools": self.list_tools(tenant_id=tenant_id)},
            }

        if method != "tools/call":
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32601, "message": f"unsupported method: {method}"},
            }

        tool_name = params.get("name")
        arguments = params.get("arguments", {})
        meta = params.get("_meta", {})
        if not isinstance(meta, Mapping):
            meta = {}
        if not isinstance(tool_name, str) or not tool_name.strip():
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "tools/call requires a tool name"},
            }
        if not isinstance(arguments, Mapping):
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32602, "message": "arguments must be an object"},
            }

        gw_request = GatewayRequest(
            transport="mcp",
            tenant_id=str(meta.get("tenant_id") or meta.get("tenant") or tenant_id),
            agent_id=str(meta.get("agent_id") or meta.get("agent") or _get_header(hdrs, "X-Agent-Id") or ""),
            action=tool_name.strip(),
            arguments=dict(arguments),
            capability_token=meta.get("capability_token") or _bearer_token(hdrs),
            nonce=str(meta.get("nonce") or _get_header(hdrs, "X-Agent-Nonce") or ""),
            chain_id=meta.get("chain_id") or _get_header(hdrs, "X-Agent-Chain"),
            profile=meta.get("profile") or _get_header(hdrs, "X-Isolation-Profile"),
            idempotency_key=meta.get("idempotency_key") or _get_header(hdrs, "X-Idempotency-Key"),
            effect_type=meta.get("effect_type"),
            require_quorum=meta.get("require_quorum"),
        )
        outcome = self.gateway.execute(gw_request)
        if outcome.allowed:
            return {
                "jsonrpc": "2.0",
                "id": req_id,
                "result": {
                    "content": [{"type": "text", "text": _serialize_content(outcome.result)}],
                    "isError": False,
                    "evidence": outcome.evidence,
                },
            }
        return {
            "jsonrpc": "2.0",
            "id": req_id,
            "result": {
                "content": [{"type": "text", "text": outcome.reason}],
                "isError": True,
                "status_code": outcome.status_code,
            },
        }


class GatewayOpenAIAdapter:
    """OpenAI function/tool-call adapter backed by EnforcementGateway."""

    def __init__(self, gateway: EnforcementGateway) -> None:
        if not isinstance(gateway, EnforcementGateway):
            raise TypeError("gateway must be an EnforcementGateway")
        self.gateway = gateway
        self._tool_actions: dict[str, str] = {}

    def register_tool(
        self,
        name: str,
        handler: Callable[..., Any],
        *,
        action: Optional[str] = None,
        description: str = "",
        parameters: Optional[dict[str, Any]] = None,
        effect_type: Optional[str] = None,
        verifier: Optional[Callable[[Any], Any]] = None,
        verifier_method: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> None:
        bound_action = action or name
        self._tool_actions[name] = bound_action
        self.gateway.register_tool(
            bound_action,
            handler,
            description=description,
            parameters=parameters,
            effect_type=effect_type,
            verifier=verifier,
            verifier_method=verifier_method,
            tenant_id=tenant_id,
        )

    def tool_definitions(self) -> list[dict[str, Any]]:
        defs: list[dict[str, Any]] = []
        for tool in self.gateway.list_tools():
            defs.append(
                {
                    "type": "function",
                    "function": {
                        "name": tool.action,
                        "description": tool.description,
                        "parameters": dict(tool.parameters),
                    },
                }
            )
        return defs

    @staticmethod
    def normalize_tool_call(tool_call: Mapping[str, Any]) -> tuple[str, str, dict[str, Any]]:
        """Normalize an OpenAI tool call once into ``(call_id, name, args_copy)``."""
        if not isinstance(tool_call, Mapping):
            raise TypeError("tool_call must be a mapping")
        call_id = str(tool_call.get("id") or "")
        fn = tool_call.get("function")
        if isinstance(fn, Mapping):
            name = fn.get("name")
            raw_args = fn.get("arguments", {})
        else:
            name = tool_call.get("name")
            raw_args = tool_call.get("arguments", {})
        if not isinstance(name, str) or not name.strip():
            raise ValueError("tool call name must be a non-empty string")
        if isinstance(raw_args, str):
            parsed = json.loads(raw_args) if raw_args.strip() else {}
        elif isinstance(raw_args, Mapping):
            parsed = raw_args
        else:
            raise TypeError("tool call arguments must be a mapping or JSON string")
        if not isinstance(parsed, Mapping):
            raise ValueError("tool call arguments must decode to an object")
        return call_id, name.strip(), dict(parsed)

    def execute_tool_call(
        self,
        tool_call: Mapping[str, Any],
        *,
        agent_id: str,
        tenant_id: Optional[str] = None,
        capability: Optional[Capability] = None,
        capability_token: Optional[str] = None,
        nonce: str = "",
        chain_id: Optional[str] = None,
        profile: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        effect_type: Optional[str] = None,
        require_quorum: Optional[bool] = None,
        handler: Optional[Callable[..., Any]] = None,
    ) -> tuple[dict[str, Any], GatewayOutcome]:
        call_id, name, args_copy = self.normalize_tool_call(tool_call)
        action = self._tool_actions.get(name, name)
        gw_request = GatewayRequest(
            transport="openai",
            tenant_id=tenant_id or self.gateway.config.default_tenant,
            agent_id=agent_id,
            action=action,
            arguments=args_copy,
            capability_token=capability_token,
            capability=capability,
            nonce=nonce,
            chain_id=chain_id,
            profile=profile,
            idempotency_key=idempotency_key,
            effect_type=effect_type,
            require_quorum=require_quorum,
        )
        outcome = self.gateway.execute(gw_request, handler=handler)
        message = {
            "role": "tool",
            "tool_call_id": call_id,
            "content": _serialize_content(outcome.result if outcome.allowed else {"error": outcome.reason}),
        }
        return message, outcome


class GatewayAnthropicAdapter:
    """Anthropic ``tool_use`` / ``tool_result`` adapter backed by EnforcementGateway."""

    def __init__(self, gateway: EnforcementGateway) -> None:
        if not isinstance(gateway, EnforcementGateway):
            raise TypeError("gateway must be an EnforcementGateway")
        self.gateway = gateway
        self._tool_actions: dict[str, str] = {}

    def register_tool(
        self,
        name: str,
        handler: Callable[..., Any],
        *,
        action: Optional[str] = None,
        description: str = "",
        input_schema: Optional[dict[str, Any]] = None,
        effect_type: Optional[str] = None,
        verifier: Optional[Callable[[Any], Any]] = None,
        verifier_method: Optional[str] = None,
        tenant_id: Optional[str] = None,
    ) -> None:
        bound_action = action or name
        self._tool_actions[name] = bound_action
        self.gateway.register_tool(
            bound_action,
            handler,
            description=description,
            parameters=input_schema,
            effect_type=effect_type,
            verifier=verifier,
            verifier_method=verifier_method,
            tenant_id=tenant_id,
        )

    def tool_definitions(self) -> list[dict[str, Any]]:
        return [
            {
                "name": tool.action,
                "description": tool.description,
                "input_schema": dict(tool.parameters),
            }
            for tool in self.gateway.list_tools()
        ]

    @staticmethod
    def normalize_tool_use(block: Mapping[str, Any]) -> tuple[str, str, dict[str, Any]]:
        """Normalize an Anthropic ``tool_use`` block once into ``(id, name, input_copy)``."""
        if not isinstance(block, Mapping):
            raise TypeError("tool_use block must be a mapping")
        tool_use_id = str(block.get("id") or "")
        name = block.get("name")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("tool_use name must be a non-empty string")
        payload = block.get("input", {})
        if not isinstance(payload, Mapping):
            raise TypeError("tool_use input must be a mapping")
        return tool_use_id, name.strip(), dict(payload)

    def execute_tool_use(
        self,
        block: Mapping[str, Any],
        *,
        agent_id: str,
        tenant_id: Optional[str] = None,
        capability: Optional[Capability] = None,
        capability_token: Optional[str] = None,
        nonce: str = "",
        chain_id: Optional[str] = None,
        profile: Optional[str] = None,
        idempotency_key: Optional[str] = None,
        effect_type: Optional[str] = None,
        require_quorum: Optional[bool] = None,
        handler: Optional[Callable[..., Any]] = None,
    ) -> tuple[dict[str, Any], GatewayOutcome]:
        tool_use_id, name, input_copy = self.normalize_tool_use(block)
        action = self._tool_actions.get(name, name)
        gw_request = GatewayRequest(
            transport="anthropic",
            tenant_id=tenant_id or self.gateway.config.default_tenant,
            agent_id=agent_id,
            action=action,
            arguments=input_copy,
            capability_token=capability_token,
            capability=capability,
            nonce=nonce,
            chain_id=chain_id,
            profile=profile,
            idempotency_key=idempotency_key,
            effect_type=effect_type,
            require_quorum=require_quorum,
        )
        outcome = self.gateway.execute(gw_request, handler=handler)
        result_block = {
            "type": "tool_result",
            "tool_use_id": tool_use_id,
            "content": _serialize_content(outcome.result if outcome.allowed else outcome.reason),
            "is_error": not outcome.allowed,
        }
        return result_block, outcome


class GatewayHTTPBridge:
    """Bridge converting HTTP requests into EnforcementGateway requests."""

    def __init__(self, gateway: EnforcementGateway) -> None:
        if not isinstance(gateway, EnforcementGateway):
            raise TypeError("gateway must be an EnforcementGateway")
        self.gateway = gateway

    def from_http(
        self,
        *,
        method: str,
        path: str,
        arguments: Optional[Mapping[str, Any]] = None,
        headers: Optional[Mapping[str, str]] = None,
        agent: Optional[str] = None,
        tenant: Optional[str] = None,
        action: Optional[str] = None,
    ) -> GatewayRequest:
        hdrs = headers or {}
        resolved_action = action or HTTPFirewall.action_for(method, path)
        return GatewayRequest(
            transport="http",
            tenant_id=tenant or _get_header(hdrs, "X-Tenant-Id") or self.gateway.config.default_tenant,
            agent_id=agent or _get_header(hdrs, "X-Agent-Id") or "",
            action=resolved_action,
            arguments=dict(arguments) if isinstance(arguments, Mapping) else {},
            capability_token=_bearer_token(hdrs),
            nonce=_get_header(hdrs, "X-Agent-Nonce") or "",
            chain_id=_get_header(hdrs, "X-Agent-Chain"),
            profile=_get_header(hdrs, "X-Isolation-Profile"),
            idempotency_key=_get_header(hdrs, "X-Idempotency-Key"),
        )

    def authorize(
        self,
        *,
        method: str,
        path: str,
        arguments: Optional[Mapping[str, Any]] = None,
        headers: Optional[Mapping[str, str]] = None,
        agent: Optional[str] = None,
        tenant: Optional[str] = None,
        action: Optional[str] = None,
    ) -> GatewayOutcome:
        gw_request = self.from_http(
            method=method,
            path=path,
            arguments=arguments,
            headers=headers,
            agent=agent,
            tenant=tenant,
            action=action,
        )
        return self.gateway.evaluate(gw_request)

    def execute(
        self,
        *,
        method: str,
        path: str,
        arguments: Optional[Mapping[str, Any]] = None,
        headers: Optional[Mapping[str, str]] = None,
        agent: Optional[str] = None,
        tenant: Optional[str] = None,
        action: Optional[str] = None,
        handler: Optional[Callable[..., Any]] = None,
    ) -> GatewayOutcome:
        gw_request = self.from_http(
            method=method,
            path=path,
            arguments=arguments,
            headers=headers,
            agent=agent,
            tenant=tenant,
            action=action,
        )
        return self.gateway.execute(gw_request, handler=handler)
