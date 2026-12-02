"""Async wrapper the agents use to call MicroSOC tools over MCP, with resilience built in.

* **Timeout** on every call (a hung tool can't stall the agent).
* **Retries with exponential backoff** for transport failures and timeouts. A tool that
  *answers* with ``ok: false`` (e.g. "IP is protected") is not retried: that is a decision.
* **Circuit breaker** per tool: after 3 consecutive transport failures the tool is skipped
  for 30 s and calls fail fast, so the agent moves on to fallbacks instead of piling up.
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

TIMEOUT = 5.0
RETRIES = 2
BACKOFF = 0.2
BREAKER_THRESHOLD = 3
BREAKER_COOLDOWN = 30.0


class ToolClient:
    def __init__(self, store: Store, server=None):
        self._server = server or build_server(store)  # in-process MCP server (same protocol as stdio/HTTP)
        self._failures: dict[str, int] = {}
        self._open_until: dict[str, float] = {}
        self.stats = {"calls": 0, "retries": 0, "failures": 0}

    def circuit_state(self) -> dict[str, str]:
        now = time.monotonic()
        return {name: ("open" if until > now else "half-open") for name, until in self._open_until.items()}

    async def _once(self, name: str, args: dict[str, Any]) -> dict:
        async with Client(self._server) as client:
            res = await client.call_tool(name, args)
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

    async def call(self, name: str, args: dict[str, Any], timeout: float = TIMEOUT, retries: int = RETRIES) -> dict:
        self.stats["calls"] += 1
        if self._open_until.get(name, 0) > time.monotonic():
            return {"ok": False, "error": f"circuit open for {name}: tool failing, skipped", "circuit_open": True}
        last_error = ""
        for attempt in range(retries + 1):
            if attempt:
                self.stats["retries"] += 1
                await asyncio.sleep(BACKOFF * 2 ** (attempt - 1))
            try:
                data = await asyncio.wait_for(self._once(name, args), timeout)
                self._failures[name] = 0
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
