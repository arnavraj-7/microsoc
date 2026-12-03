"""Async wrapper the agents use to call MicroSOC tools over MCP, with resilience built in.

* **Timeout** on every call (a hung tool can't stall the agent).
* **Retries with exponential backoff** for transport failures and timeouts. A tool that
  *answers* with ``ok: false`` (e.g. "IP is protected") is not retried: that is a decision.
* **Circuit breaker** per tool: after 3 consecutive calls that failed all their attempts the tool is
  skipped for 30 s and calls fail fast, so the agent moves on to fallbacks instead of piling up.

Where it sits: the agents in ``graph.py`` and ``verify.py`` never touch the firewall tables themselves.
They call ``ToolClient.call``, which speaks MCP (Model Context Protocol, a standard way to offer tools to
AI agents) to ``microsoc/mcp_server.py``. The API reads ``stats`` and ``circuit_state`` for the health page.
"""

from __future__ import annotations

import asyncio
import json
import logging
import time
from typing import Any

from mcp import Client

from microsoc.mcp_server import build_server
from microsoc.store import Store

log = logging.getLogger(__name__)

TIMEOUT = 5.0  # seconds per attempt
RETRIES = 2  # so 3 attempts in total
BACKOFF = 0.2  # seconds to wait before the first retry, doubled each time (0.2, 0.4)
BREAKER_THRESHOLD = 3  # failed calls in a row that open the circuit
BREAKER_COOLDOWN = 30.0  # seconds the tool is skipped


class ToolClient:
    """One shared client for all agents, with failure counters per tool."""

    def __init__(self, store: Store, server=None):
        self._server = server or build_server(store)  # in-process MCP server (same protocol as stdio/HTTP)
        # tool -> failed calls in a row, and tool -> time until which it is skipped
        self._failures: dict[str, int] = {}
        self._open_until: dict[str, float] = {}
        self.stats = {"calls": 0, "retries": 0, "failures": 0}

    def circuit_state(self) -> dict[str, str]:
        """Tools with an opened circuit: "open" = skipped now, "half-open" = the next call is a trial."""
        now = time.monotonic()
        return {name: ("open" if until > now else "half-open") for name, until in self._open_until.items()}

    async def _once(self, name: str, args: dict[str, Any]) -> dict:
        """One attempt. Returns the tool's answer as a dict."""
        async with Client(self._server) as client:
            res = await client.call_tool(name, args)
        # Prefer structured output; otherwise read the text answer as JSON. Both spellings are tried.
        data = getattr(res, "structured_content", None) or getattr(res, "structuredContent", None)
        if data is None:
            text = res.content[0].text if res.content else ""
            try:
                data = json.loads(text)
            except ValueError:
                data = {"ok": not res.is_error, "text": text}
        if res.is_error:  # the tool itself raised (e.g. invalid IP): an answer, so no retry
            data = {"ok": False, "error": data.get("text") if isinstance(data, dict) else str(data)}
        return data

    async def call(self, name: str, args: dict[str, Any], timeout: float = TIMEOUT, retries: int = RETRIES) -> dict:
        """Call a tool. Never raises on a failing tool: the result then has ``ok: false`` and an error text."""
        self.stats["calls"] += 1
        # Circuit open: answer at once instead of waiting for another timeout
        if self._open_until.get(name, 0) > time.monotonic():
            return {"ok": False, "error": f"circuit open for {name}: tool failing, skipped", "circuit_open": True}
        last_error = ""
        for attempt in range(retries + 1):
            if attempt:
                self.stats["retries"] += 1
                await asyncio.sleep(BACKOFF * 2 ** (attempt - 1))
            try:
                data = await asyncio.wait_for(self._once(name, args), timeout)
                self._failures[name] = 0  # any answer closes the circuit again
                self._open_until.pop(name, None)
                if attempt:
                    data = {**data, "attempts": attempt + 1}
                return data
            except Exception as exc:  # timeout or transport failure
                last_error = f"{type(exc).__name__}: {exc}" if str(exc) else type(exc).__name__
                log.warning("tool %s attempt %d failed: %s", name, attempt + 1, last_error)
        self.stats["failures"] += 1
        self._failures[name] = self._failures.get(name, 0) + 1
        if self._failures[name] >= BREAKER_THRESHOLD:
            self._open_until[name] = time.monotonic() + BREAKER_COOLDOWN
            log.error("circuit opened for tool %s", name)
        return {"ok": False, "error": f"tool call failed after {retries + 1} attempts: {last_error}",
                "attempts": retries + 1}
