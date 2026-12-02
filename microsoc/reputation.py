"""IP reputation for the Investigator agent.

Order of lookups (first answer wins, results cached for an hour):

1. Private / reserved / documentation addresses: nothing to look up.
2. Local threat-intel feed: ``DEMO_FEED`` below plus an optional file
   (``MICROSOC_INTEL_FILE``, lines of ``ip-or-cidr,score,description``).
3. AbuseIPDB, if ``ABUSEIPDB_API_KEY`` is set (public IPs only).

Failures never raise: a timeout or HTTP error falls back to "unknown".
"""

from __future__ import annotations

import ipaddress
import logging
import os
import time
from pathlib import Path

import httpx

log = logging.getLogger(__name__)
CACHE_TTL = 3600
# Simulated threat-intel feed used in demos (documentation ranges, so no real host is accused).
DEMO_FEED = {
    "203.0.113.66": (90, "reported for SQL injection scanning (demo feed)"),
    "198.51.100.23": (75, "credential stuffing botnet node (demo feed)"),
    "192.0.2.99": (60, "open proxy (demo feed)"),
}
_cache: dict[str, tuple[float, dict]] = {}


def _feed() -> dict[str, tuple[int, str]]:
    feed = dict(DEMO_FEED)
    path = os.environ.get("MICROSOC_INTEL_FILE")
    if path and Path(path).exists():
        for line in Path(path).read_text(encoding="utf-8").splitlines():
            parts = [p.strip() for p in line.split(",", 2)]
            if len(parts) == 3 and not line.startswith("#"):
                try:
                    feed[parts[0]] = (int(parts[1]), parts[2])
                except ValueError:
                    continue
    return feed


def _from_feed(ip: str) -> dict | None:
    addr = ipaddress.ip_address(ip)
    for key, (score, desc) in _feed().items():
        try:
            if addr in ipaddress.ip_network(key, strict=False):
                return {"ip": ip, "score": score, "source": "local feed", "details": desc}
        except ValueError:
            continue
    return None


async def _abuseipdb(ip: str, key: str) -> dict | None:
    try:
        async with httpx.AsyncClient(timeout=3) as client:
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
    hit = _cache.get(ip)
    if hit and time.time() - hit[0] < CACHE_TTL:
        return hit[1]
    addr = ipaddress.ip_address(ip)
    result = _from_feed(ip)
    if result is None and (addr.is_private or addr.is_loopback or addr.is_reserved or addr.is_link_local):
        result = {"ip": ip, "score": 0, "source": "local", "details": "private or reserved address"}
    if result is None and not addr.is_global:
        result = {"ip": ip, "score": 0, "source": "local", "details": "non-routable (documentation/test) address"}
    if result is None and (key := os.environ.get("ABUSEIPDB_API_KEY")):
        result = await _abuseipdb(ip, key)
    if result is None:
        result = {"ip": ip, "score": 0, "source": "none", "details": "no reputation data"}
    _cache[ip] = (time.time(), result)
    return result
