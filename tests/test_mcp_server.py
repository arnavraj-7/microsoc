"""The MCP tools, called through a real MCP client on an in-memory store (microsoc/mcp_server.py)."""

import asyncio
import json

from mcp import Client

from microsoc.mcp_server import TOOL_NAMES, build_server
from microsoc.store import Store


def call(store, name, args):
    """Call one tool over MCP and return the raw result."""
    async def go():
        async with Client(build_server(store)) as client:
            res = await client.call_tool(name, args)
            return res
    return asyncio.run(go())


def payload(res):
    """The tool's answer as a dict, whichever way the client delivers it."""
    if getattr(res, "structured_content", None):
        return res.structured_content
    return json.loads(res.content[0].text)


def test_lists_all_tools():
    """Every tool name we publish is really offered by the server."""
    async def go():
        async with Client(build_server(Store(":memory:"))) as client:
            return {t.name for t in (await client.list_tools()).tools}
    assert set(TOOL_NAMES) <= asyncio.run(go())


def test_block_and_check():
    """A block changes the firewall state, and the status tool sees it."""
    store = Store(":memory:")
    assert payload(call(store, "block_ip", {"ip": "203.0.113.7", "reason": "sqli"}))["ok"]
    assert store.is_blocked("203.0.113.7")
    assert payload(call(store, "check_ip_status", {"ip": "203.0.113.7"}))["blocked"] is True


def test_refuses_protected_and_invalid_ips():
    """A protected IP is refused; something that is not an IP is an error."""
    store = Store(":memory:")
    assert payload(call(store, "block_ip", {"ip": "127.0.0.1", "reason": "x"}))["ok"] is False
    res = call(store, "block_ip", {"ip": "not-an-ip", "reason": "x"})
    assert res.is_error


def test_alert_and_rate_limit():
    """Alerts need a known severity, and a rate limit is stored."""
    store = Store(":memory:")
    assert payload(call(store, "send_alert", {"severity": "high", "title": "t", "message": "m"}))["ok"]
    assert payload(call(store, "send_alert", {"severity": "apocalyptic", "title": "t", "message": "m"}))["ok"] is False
    assert payload(call(store, "rate_limit", {"ip": "198.51.100.9", "requests_per_minute": 5}))["ok"]
    assert store.rate_limit_for("198.51.100.9") == 5
