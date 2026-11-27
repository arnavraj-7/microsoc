"""Thin async wrapper the agent uses to call MicroSOC tools over MCP."""

from __future__ import annotations

import json
from typing import Any

from mcp import Client

from microsoc.mcp_server import build_server
from microsoc.store import Store


class ToolClient:
    def __init__(self, store: Store):
        self._server = build_server(store)  # in-process MCP server (same protocol as stdio/HTTP)

    async def call(self, name: str, args: dict[str, Any]) -> dict:
        try:
            async with Client(self._server) as client:
                res = await client.call_tool(name, args)
        except Exception as exc:  # transport failure
            return {"ok": False, "error": f"tool call failed: {exc}"}
        data = getattr(res, "structured_content", None) or getattr(res, "structuredContent", None)
        if data is None:
            text = res.content[0].text if res.content else ""
            try:
                data = json.loads(text)
            except ValueError:
                data = {"ok": not res.is_error, "text": text}
        if res.is_error:
            data = {"ok": False, "error": data.get("text") if isinstance(data, dict) else str(data)}
        return data
