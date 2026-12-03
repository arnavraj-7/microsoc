"""IP reputation for the Investigator agent.

Order of lookups (first answer wins, results cached for an hour):

1. Local threat-intel feed: ``DEMO_FEED`` below plus an optional file
   (``MICROSOC_INTEL_FILE``, lines of ``ip-or-cidr,score,description``).
2. Private / reserved / documentation addresses: nothing more to look up.
3. AbuseIPDB, if ``ABUSEIPDB_API_KEY`` is set (public IPs only).

The feed is checked first because the demo attackers use documentation addresses.
A failed lookup never raises: a timeout or HTTP error falls back to "unknown" (score 0).

Called by the MCP tool ``ip_reputation``, which the Investigator agent uses. The score (0-100)
feeds the risk assessment: 50 or more adds points (see ``microsoc/agent/risk.py``).
"""

from __future__ import annotations

import ipaddress
import logging
import os
import time
from pathlib import Path

import httpx

log = logging.getLogger(__name__)
CACHE_TTL = 3600  # seconds
# Simulated threat-intel feed used in demos (documentation ranges, so no real host is accused).
DEMO_FEED = {
    "203.0.113.66": (90, "reported for SQL injection scanning (demo feed)"),
    "198.51.100.23": (75, "credential stuffing botnet node (demo feed)"),
    "192.0.2.99": (60, "open proxy (demo feed)"),
}
_cache: dict[str, tuple[float, dict]] = {}  # ip -> (time of lookup, result)


def _feed() -> dict[str, tuple[int, str]]:
    """The demo feed plus the optional file; a file entry replaces a demo entry with the same key."""
    feed = dict(DEMO_FEED)
    path = os.environ.get("MICROSOC_INTEL_FILE")
    if path and Path(path).exists():
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            parts = [p.strip() for p in line.split(",", 2)]
            # Skip comments and malformed lines.
            if len(parts) == 3 and not line.startswith("#"):
                try:
                    feed[parts[0]] = (int(parts[1]), parts[2])
                except ValueError:  # the score is not a number: ignore that line
                    continue
    return feed


def _from_feed(ip: str) -> dict | None:
    """Feed entry covering this IP (single address or CIDR range), or None."""
    addr = ipaddress.ip_address(ip)
    for key, (score, desc) in _feed().items():
        try:
            # A single IP becomes a one-address network, so one check covers both kinds of entry.
            if addr in ipaddress.ip_network(key, strict=False):
                return {"ip": ip, "score": score, "source": "local feed", "details": desc}
        except ValueError:  # not an IP or a range: skip that entry
            continue
    return None


async def _abuseipdb(ip: str, key: str) -> dict | None:
    """Ask AbuseIPDB for its abuse score, or None if the request fails for any reason."""
    try:
        async with httpx.AsyncClient(timeout=3) as client:  # short: the agent is waiting for this
            r = await client.get("https://api.abuseipdb.com/api/v2/check",
                                 params={"ipAddress": ip, "maxAgeInDays": 90},
                                 headers={"Key": key, "Accept": "application/json"})
        r.raise_for_status()
        data = r.json()["data"]
        return {"ip": ip, "score": int(data.get("abuseConfidenceScore", 0)), "source": "AbuseIPDB",
                "details": f"{data.get('totalReports', 0)} reports, ISP {data.get('isp') or '?'}, "
                           f"country {data.get('countryCode') or '?'}"}
    except Exception as exc:  # network, quota, bad key
        log.warning("AbuseIPDB lookup failed for %s: %s", ip, exc)
        return None


async def lookup(ip: str) -> dict:
    """Reputation of one IP: {ip, score, source, details}. The score is 0 when nothing is known."""
    hit = _cache.get(ip)
    if hit and time.time() - hit[0] < CACHE_TTL:  # asked less than an hour ago: no second lookup
        return hit[1]
    addr = ipaddress.ip_address(ip)
    result = _from_feed(ip)
    # These addresses have no meaning on the internet, so nothing is sent to an outside service.
    if result is None and (addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local):
        result = {"ip": ip, "score": 0, "source": "local", "details": "private or reserved address"}
    if result is None and not addr.is_global:
        result = {"ip": ip, "score": 0, "source": "local", "details": "non-routable (documentation/test) address"}
    # Only public addresses reach this point.
    if result is None and (key := os.environ.get("ABUSEIPDB_API_KEY")):
        result = await _abuseipdb(ip, key)
    if result is None:
        result = {"ip": ip, "score": 0, "source": "none", "details": "no reputation data"}
    _cache[ip] = (time.time(), result)
    return result
