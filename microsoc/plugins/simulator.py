"""Attack simulator: send ready-made attack traffic to the demo app from the dashboard.

    GET  /api/simulate             list scenarios
    POST /api/simulate/{scenario}  start one in the background

Every request goes to the demo app with a spoofed ``X-Forwarded-For`` so it looks like it
came from an attacker. MicroSOC then sees it in the access log like any real traffic: the simulator
never talks to the detectors, so what they find is a real result.

The buttons are in ``dashboard/src/features/AttackSimulator.jsx``. Attacker IPs are documentation ranges.
"""

from __future__ import annotations

import asyncio
import os
import random

import httpx
from fastapi import APIRouter, HTTPException

router = APIRouter(tags=["simulator"])

DEMO_APP_URL = os.environ.get("MICROSOC_DEMO_APP_URL", "http://127.0.0.1:5000")

# name -> (description, function building the list of requests)
# A request is (ip, method, path, params, form_data, delay_before_seconds).


def _normal():
    """20 page views from private addresses: the control group, nothing should be flagged."""
    pages = [("/", {}), ("/search", {"q": "shoes"}), ("/products", {"id": 3}), ("/search", {"q": "red kurta"})]
    return [(f"10.0.0.{random.randint(2, 60)}", "GET", *random.choice(pages), None, 0.05) for _ in range(20)]


def _sqli():
    """Injection payloads from one IP."""
    ip = "203.0.113.66"
    # 1'||'x'='x matches no signature: only the BiLSTM can catch it.
    payloads = ["1' OR '1'='1", "1' UNION SELECT username,password FROM users--", "1'||'x'='x",
                "1; DROP TABLE users--"]
    return [(ip, "GET", "/products", {"id": p}, None, 0.3) for p in payloads]


def _xss():
    """Script injection payloads from one IP."""
    ip = "198.51.100.7"
    # The <details> payload uses an event handler the signatures do not list.
    payloads = ["<script>alert(document.cookie)</script>", "<img src=x onerror=alert(1)>",
                "<dEtAiLs open oNtOgGlE=prompt(1)>"]
    return [(ip, "GET", "/search", {"q": p}, None, 0.3) for p in payloads]


def _brute_force():
    """15 quick guesses: over the rule's 10 failed logins per minute."""
    ip = "198.51.100.23"
    return [(ip, "POST", "/login", {}, {"username": "admin", "password": f"guess{i}"}, 0.1) for i in range(15)]


def _low_and_slow():
    """One guess every 7-10 s: under 10 per minute, so only the session model can see it."""
    ip = "192.0.2.77"
    return [(ip, "POST", "/login", {}, {"username": "priya", "password": f"pw{i}"}, random.uniform(7, 10))
            for i in range(10)]


def _scan():
    """20 different missing pages: over the scan rule's 15 distinct 404s per minute."""
    ip = "192.0.2.200"
    words = ["admin", "backup", "old", "test", "db", "config", "panel", "private"]
    # The number keeps every path different, whichever word is picked.
    return [(ip, "GET", f"/{random.choice(words)}{i}.php", {}, None, 0.05) for i in range(20)]


def _distributed():
    """The same injection from 4 neighbouring IPs: the correlator should report a campaign."""
    return [(f"203.0.113.{10 + i}", "GET", "/products", {"id": "1' or '1'='1"}, None, 0.4) for i in range(4)]


# Scenario name -> (text on the dashboard, builder). The builder runs at each start.
SCENARIOS = {
    "normal": ("Normal shoppers browsing (should raise nothing)", _normal),
    "sqli": ("SQL injection, including an obfuscated payload", _sqli),
    "xss": ("Cross-site scripting attempts", _xss),
    "brute_force": ("Fast password guessing on /login", _brute_force),
    "low_and_slow": ("Slow brute force, one guess every ~8 s, about 85 s in total (under the 10-per-minute rule, caught by the session model)", _low_and_slow),
    "scan": ("Directory scan for hidden admin pages", _scan),
    "distributed": ("Same SQL injection from 4 IPs in one subnet (campaign)", _distributed),
}

running: dict[str, asyncio.Task] = {}  # scenario -> its task, so one scenario cannot run twice at once


async def run_scenario(name: str, base_url: str = DEMO_APP_URL) -> list[int]:
    """Send one scenario's requests in order and return the HTTP status codes (0 = no answer)."""
    statuses = []
    async with httpx.AsyncClient(base_url=base_url, timeout=5) as client:
        for ip, method, path, params, data, delay in SCENARIOS[name][1]():
            await asyncio.sleep(delay)
            try:
                resp = await client.request(method, path, params=params, data=data, headers={"X-Forwarded-For": ip})
                statuses.append(resp.status_code)
            # Demo app not reachable: note it and go on with the rest.
            except httpx.HTTPError:
                statuses.append(0)
    return statuses


# The list of scenarios and which of them are running.
@router.get("/simulate")
def list_scenarios():
    return [{"name": k, "description": d, "running": k in running and not running[k].done()}
            for k, (d, _) in SCENARIOS.items()]


# Start in the background and answer at once; a slow scenario takes over a minute.
@router.post("/simulate/{scenario}")
async def start(scenario: str):
    if scenario not in SCENARIOS:
        raise HTTPException(404, f"unknown scenario, pick one of {sorted(SCENARIOS)}")
    if scenario in running and not running[scenario].done():
        raise HTTPException(409, "already running")
    running[scenario] = asyncio.create_task(run_scenario(scenario))
    return {"scenario": scenario, "started": True}
