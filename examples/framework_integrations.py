"""Framework integration examples for the v3.9 Universal Enforcement Gateway.

Shows how OpenAI tool calling, Anthropic tool_use/tool_result loops, MCP
JSON-RPC 2.0 proxies, HTTP API bridges, and custom agent wrappers all share a
single EnforcementGateway boundary with zero extra dependencies.
"""

from __future__ import annotations

import json

from firewall.gateway import (
    EnforcementGateway,
    GatewayAnthropicAdapter,
    GatewayHTTPBridge,
    GatewayMCPProxy,
    GatewayOpenAIAdapter,
    GatewayRequest,
)


def run_integrations() -> dict:
    with EnforcementGateway() as gateway:
        boundary = gateway.tenants.get("default")
        assert boundary is not None
        sdk = boundary.sdk

        gateway.register_tool(
            "weather.lookup",
            lambda args: {"city": args["city"], "temp_c": 22},
            description="Look up the weather for a city.",
            parameters={
                "type": "object",
                "properties": {"city": {"type": "string"}},
                "required": ["city"],
            },
        )
        cap = sdk.issue(agent="assistant-agent", capability="weather.lookup")
        token = sdk.encode(cap)

        # 1. OpenAI tool-calling integration.
        openai = GatewayOpenAIAdapter(gateway)
        openai_msg, openai_out = openai.execute_tool_call(
            {
                "id": "call_weather_1",
                "type": "function",
                "function": {"name": "weather.lookup", "arguments": '{"city": "Tokyo"}'},
            },
            agent_id="assistant-agent",
            capability_token=token,
            nonce="fx-openai-1",
        )

        # 2. Anthropic tool_use / tool_result integration.
        anthropic = GatewayAnthropicAdapter(gateway)
        anthropic_block, anthropic_out = anthropic.execute_tool_use(
            {
                "type": "tool_use",
                "id": "toolu_weather_1",
                "name": "weather.lookup",
                "input": {"city": "Berlin"},
            },
            agent_id="assistant-agent",
            capability_token=token,
            nonce="fx-anthropic-1",
        )

        # 3. MCP JSON-RPC 2.0 proxy integration.
        mcp = GatewayMCPProxy(gateway)
        mcp_list = mcp.handle_jsonrpc({"jsonrpc": "2.0", "id": 1, "method": "tools/list"})
        mcp_call = mcp.handle_jsonrpc(
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "weather.lookup",
                    "arguments": {"city": "Toronto"},
                    "_meta": {
                        "agent_id": "assistant-agent",
                        "capability_token": token,
                        "nonce": "fx-mcp-1",
                    },
                },
            }
        )

        # 4. HTTP API bridge integration.
        http = GatewayHTTPBridge(gateway)
        http_out = http.execute(
            method="POST",
            path="/weather/lookup",
            action="weather.lookup",
            arguments={"city": "London"},
            headers={
                "Authorization": f"Bearer {token}",
                "X-Agent-Id": "assistant-agent",
                "X-Agent-Nonce": "fx-http-1",
            },
        )

        # 5. Custom agent wrapper.
        custom_out = gateway.execute(
            GatewayRequest(
                transport="sdk",
                tenant_id="default",
                agent_id="assistant-agent",
                action="weather.lookup",
                arguments={"city": "Paris"},
                capability_token=token,
                nonce="fx-sdk-1",
            )
        )

        assert openai_out.allowed and openai_msg["role"] == "tool"
        assert anthropic_out.allowed and anthropic_block["is_error"] is False
        assert len(mcp_list["result"]["tools"]) == 1
        assert mcp_call["result"]["isError"] is False
        assert http_out.allowed and custom_out.allowed

        return {
            "openai": {"allowed": openai_out.allowed, "tool_call_id": openai_msg["tool_call_id"]},
            "anthropic": {"allowed": anthropic_out.allowed, "is_error": anthropic_block["is_error"]},
            "mcp": {"tools": len(mcp_list["result"]["tools"]), "isError": mcp_call["result"]["isError"]},
            "http": {"allowed": http_out.allowed, "status_code": http_out.status_code},
            "custom_sdk": {"allowed": custom_out.allowed, "lease_id": custom_out.lease_id is not None},
        }


if __name__ == "__main__":
    print(json.dumps(run_integrations(), indent=2, sort_keys=True))
