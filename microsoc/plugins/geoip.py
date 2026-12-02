"""Where attacks come from: IP geolocation for the threat map.

    GET /api/geo    one entry per attacking IP: location, incident count, attack types

Public IPs are looked up with the free ip-api.com batch endpoint (no key needed) and cached.
Private and documentation ranges (10.x, 192.0.2.x, 198.51.100.x, 203.0.113.x, ...) have no
real location, so they get a fixed demo location and ``"demo": true``.
"""

from __future__ import annotations

import hashlib
import ipaddress

import httpx
from fastapi import APIRouter, Request

from microsoc import plugin_api

router = APIRouter(tags=["geoip"])

DEMO_CITIES = [
    ("Moscow", "Russia", 55.75, 37.62), ("Beijing", "China", 39.90, 116.40),
    ("Sao Paulo", "Brazil", -23.55, -46.63), ("Lagos", "Nigeria", 6.52, 3.38),
    ("Amsterdam", "Netherlands", 52.37, 4.90), ("Ashburn", "United States", 39.04, -77.49),
    ("Singapore", "Singapore", 1.35, 103.82), ("Frankfurt", "Germany", 50.11, 8.68),
    ("Mumbai", "India", 19.08, 72.88), ("Seoul", "South Korea", 37.57, 126.98),
    ("Kyiv", "Ukraine", 50.45, 30.52), ("Tehran", "Iran", 35.69, 51.39),
]

_cache: dict[str, dict] = {}


def demo_location(ip: str) -> dict:
    """The same IP always lands in the same city, so the map is stable between refreshes."""
    city, country, lat, lon = DEMO_CITIES[int(hashlib.md5(ip.encode()).hexdigest(), 16) % len(DEMO_CITIES)]
    return {"city": city, "country": country, "lat": lat, "lon": lon, "demo": True}


def is_public(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


async def locate(ips: list[str]) -> dict[str, dict]:
    todo = [ip for ip in ips if ip not in _cache and is_public(ip)]
    if todo:
        try:
            async with httpx.AsyncClient(timeout=5) as client:
                resp = await client.post("http://ip-api.com/batch?fields=query,status,country,city,lat,lon",
                                         json=todo[:100])
                for row in resp.json():
                    if row.get("status") == "success":
                        _cache[row["query"]] = {"city": row["city"], "country": row["country"],
                                                "lat": row["lat"], "lon": row["lon"], "demo": False}
        except (httpx.HTTPError, ValueError):
            pass  # offline: the demo locations below are used instead
    return {ip: _cache.get(ip) or demo_location(ip) for ip in ips}


@router.get("/geo")
async def geo(request: Request):
    store = plugin_api.store(request)
    by_ip: dict[str, dict] = {}
    for inc in store.incidents(limit=500):
        row = by_ip.setdefault(inc["src_ip"], {"ip": inc["src_ip"], "incidents": 0, "attack_types": set(), "max_risk": 0})
        row["incidents"] += 1
        row["attack_types"].add(inc["attack_type"])
        row["max_risk"] = max(row["max_risk"], inc["risk_score"] or 0)
    places = await locate(list(by_ip))
    return [{**row, "attack_types": sorted(row["attack_types"]), **places[ip]} for ip, row in by_ip.items()]
