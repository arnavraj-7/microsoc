"""Post-action verification: did the simulated response actually take effect?

1. **State check** via the ``check_ip_status`` MCP tool.
2. **Live probe** (for blocks): send a request to the demo app as the blocked IP
   (``X-Forwarded-For``) and expect HTTP 403. Skipped if the demo app is not running.

Who calls it: the Verifier in ``graph.py``, after the Responder has run the actions. The point is not to
trust a tool just because it answered "ok". ``verified`` in the result decides about retry and fallback.
"""

from __future__ import annotations

import os

import httpx

from microsoc.agent.tools import ToolClient

DEMO_APP_URL = os.environ.get("MICROSOC_DEMO_APP_URL", "http://127.0.0.1:5000")


async def probe_blocked(ip: str) -> dict:
    """Send one real request to the demo app as ``ip`` and see whether it is refused (403)."""
    try:
        # The X-MicroSOC-Probe header keeps this request out of the access log, so it is not analysed itself.
        async with httpx.AsyncClient(timeout=3) as client:
            resp = await client.get(f"{DEMO_APP_URL}/", headers={"X-Forwarded-For": ip, "X-MicroSOC-Probe": "1"})
        return {"probe": "sent", "status_code": resp.status_code, "passed": resp.status_code == 403}
    except httpx.HTTPError as exc:
        return {"probe": "skipped", "reason": f"demo app unreachable ({type(exc).__name__})"}


async def verify_action(tools: ToolClient, action: dict) -> dict:
    """Check one executed action. Returns ``verified`` plus what was checked."""
    tool, args, result = action["tool"], action["args"], action.get("result") or {}
    if not result.get("ok"):  # the tool refused or failed, nothing to check
        return {"verified": False, "reason": result.get("error", "tool reported failure")}

    if tool == "send_alert":
        return {"verified": bool(result.get("alert_id")), "check": "alert stored"}

    # Ask the firewall state again instead of believing the first answer
    status = await tools.call("check_ip_status", {"ip": args["ip"]})
    if tool == "rate_limit":
        ok = status.get("rate_limit_rpm") == args["requests_per_minute"]
        return {"verified": ok, "check": "rate limit present in firewall state", "state": status}

    if tool == "block_ip":
        if not status.get("blocked"):
            return {"verified": False, "check": "IP missing from blocklist", "state": status}
        probe = await probe_blocked(args["ip"])
        ok = probe.get("passed", True)  # a skipped probe falls back to the state check
        return {"verified": ok, "check": "blocklist state + live probe", "state": status, **probe}

    return {"verified": False, "reason": f"no verifier for {tool}"}
