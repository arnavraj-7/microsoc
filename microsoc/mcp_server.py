"""MicroSOC MCP tool server.

Exposes the security operations the agents may perform. Every action is **simulated**:
it changes MicroSOC's own firewall tables, which the demo app enforces. Nothing touches
a real network device.

Run standalone (stdio) so any MCP client can use the tools::

    python -m microsoc.mcp_server

The backend connects to the same server in-process via ``mcp.Client(build_server(store))``.
"""

from __future__ import annotations

import ipaddress
import os

from mcp.server.mcpserver import MCPServer

from microsoc import reputation
from microsoc.store import Store

# IPs that must never be blocked (the analyst's own machine, health checks, ...).
PROTECTED_IPS = {ip.strip() for ip in os.environ.get("MICROSOC_PROTECTED_IPS", "127.0.0.1,::1").split(",") if ip.strip()}
SEVERITIES = ("low", "medium", "high", "critical")

PLAYBOOK = """\
MicroSOC response playbook
- sqli / xss: send_alert; if risk >= 70 or repeated, block_ip for 60 min (needs approval)
- brute_force: rate_limit to 5 req/min; block_ip for 30 min if attempts continue (needs approval)
- abnormal (scan / traversal / flood): rate_limit 30 req/min; block_ip if risk >= 80 (needs approval)
- Critical actions (block_ip) always require human approval.
- Uncertain incidents (low confidence, model-only, noisy rules, IP with past false positives):
  every containment action requires human approval.
- A block that cannot be verified is retried once, then replaced by a 1 req/min rate limit.
- False positives are rolled back (unblock_ip / remove_rate_limit) and fed to adaptive learning.
- Never block protected IPs.
"""


def _valid_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except ValueError as exc:
        raise ValueError(f"invalid IP address: {ip!r}") from exc


def build_server(store: Store) -> MCPServer:
    server = MCPServer(
        name="microsoc-tools",
        instructions="Simulated security response tools for MicroSOC. All actions are logged.",
    )

    @server.tool()
    def block_ip(ip: str, reason: str, duration_minutes: int = 60) -> dict:
        """Add an IP to the simulated firewall blocklist for a number of minutes (0 = permanent)."""
        ip = _valid_ip(ip)
        if ip in PROTECTED_IPS:
            return {"ok": False, "error": f"{ip} is protected and cannot be blocked"}
        if not 0 <= duration_minutes <= 7 * 24 * 60:
            return {"ok": False, "error": "duration_minutes must be between 0 and 10080"}
        store.block_ip(ip, reason, duration_minutes or None)
        return {"ok": True, "ip": ip, "blocked": True, "duration_minutes": duration_minutes}

    @server.tool()
    def unblock_ip(ip: str) -> dict:
        """Remove an IP from the simulated blocklist (used to roll back false positives)."""
        ip = _valid_ip(ip)
        return {"ok": True, "ip": ip, "was_blocked": store.unblock_ip(ip)}

    @server.tool()
    def rate_limit(ip: str, requests_per_minute: int) -> dict:
        """Apply a per-IP request rate limit on the demo app."""
        ip = _valid_ip(ip)
        if ip in PROTECTED_IPS:
            return {"ok": False, "error": f"{ip} is protected and cannot be rate limited"}
        if not 1 <= requests_per_minute <= 10000:
            return {"ok": False, "error": "requests_per_minute must be between 1 and 10000"}
        store.set_rate_limit(ip, requests_per_minute)
        return {"ok": True, "ip": ip, "requests_per_minute": requests_per_minute}

    @server.tool()
    def remove_rate_limit(ip: str) -> dict:
        """Remove an IP's rate limit (rollback of a false positive)."""
        ip = _valid_ip(ip)
        return {"ok": True, "ip": ip, "was_limited": store.remove_rate_limit(ip)}

    @server.tool()
    async def ip_reputation(ip: str) -> dict:
        """Threat-intel reputation of an IP (local feed, AbuseIPDB if configured). Score 0-100."""
        ip = _valid_ip(ip)
        return {"ok": True, **await reputation.lookup(ip)}

    @server.tool()
    def ip_history(ip: str) -> dict:
        """Everything MicroSOC has seen from an IP: past incidents, attack types, first seen."""
        ip = _valid_ip(ip)
        return {"ok": True, **store.ip_history(ip)}

    @server.tool()
    def send_alert(severity: str, title: str, message: str, incident_id: int | None = None) -> dict:
        """Raise a security alert to the SOC team (shown on the dashboard)."""
        severity = severity.lower()
        if severity not in SEVERITIES:
            return {"ok": False, "error": f"severity must be one of {SEVERITIES}"}
        alert_id = store.add_alert(severity, title, message, incident_id)
        return {"ok": True, "alert_id": alert_id}

    @server.tool()
    def check_ip_status(ip: str) -> dict:
        """Current firewall state for an IP: blocked? rate limited?"""
        ip = _valid_ip(ip)
        return {"ip": ip, "blocked": store.is_blocked(ip), "rate_limit_rpm": store.rate_limit_for(ip),
                "protected": ip in PROTECTED_IPS}

    @server.tool()
    def get_incident(incident_id: int) -> dict:
        """Incident details with its most recent detections."""
        inc = store.incident(incident_id)
        if inc is None:
            return {"ok": False, "error": f"incident {incident_id} not found"}
        return {"ok": True, "incident": inc, "detections": store.detections(incident_id, limit=10)}

    @server.tool()
    def create_incident_report(incident_id: int) -> dict:
        """Generate a markdown incident report from stored detections, actions and audit trail."""
        inc = store.incident(incident_id)
        if inc is None:
            return {"ok": False, "error": f"incident {incident_id} not found"}
        dets = store.detections(incident_id, limit=5)
        acts = store.actions(incident_id)
        notes = [e for e in store.audit_trail(incident_id) if (e.get("details") or {}).get("note")]
        lines = [
            f"# Incident #{inc['id']}: {inc['attack_type']} from {inc['src_ip']}",
            f"- Severity: **{inc['severity']}** (risk {inc['risk_score']}/100), status: {inc['status']}",
            f"- First seen {inc['created_at']}, last update {inc['updated_at']}, {inc['detection_count']} detections",
            "", "## Summary", inc.get("summary") or "-", "", "## Reasoning", inc.get("reasoning") or "-",
            "", "## Investigation (agent notes)",
            *[f"- **{e['actor']}**: {e['details']['note']}" for e in notes],
            "", "## Sample evidence",
            *[f"- `{d['method']} {d['payload'][:120]}`: "
              + ((d.get("explanation") or {}).get("summary") or ", ".join(d["evidence"] or [])) for d in dets],
            "", "## Response actions",
            *[f"- {a['tool']} {a['args']} → {a['status']}"
              + (f" (verified: {a['verification'].get('check')})" if (a.get("verification") or {}).get("verified") else "")
              for a in reversed(acts)],
        ]
        return {"ok": True, "report": "\n".join(lines)}

    @server.resource("microsoc://playbook")
    def playbook() -> str:
        """The response playbook agents follow."""
        return PLAYBOOK

    return server


TOOL_NAMES = ("block_ip", "unblock_ip", "rate_limit", "remove_rate_limit", "send_alert", "check_ip_status",
              "get_incident", "create_incident_report", "ip_reputation", "ip_history")


if __name__ == "__main__":
    build_server(Store()).run("stdio")
