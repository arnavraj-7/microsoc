"""Honeypot detection: anyone touching a trap page (see demo_app/plugins/honeypot.py) is flagged.

At startup this plugin adds signature HP-001 to the rule engine, so trap hits become normal
detections and incidents that the agents handle. It also serves attacker profiles:

    GET /api/honeypot   one entry per IP that hit a trap: paths tried, usernames tried, when
"""

from __future__ import annotations

import re
from urllib.parse import parse_qs

from fastapi import APIRouter, Request

from microsoc import plugin_api
from microsoc.detection.types import AttackType

router = APIRouter(tags=["honeypot"])

RULE_ID = "HP-001"
TRAP_REGEX = r"^/(?:admin|wp-login\.php|phpmyadmin|\.env|backup\.zip)(?=[/?\s]|$)"
TRAP = re.compile(TRAP_REGEX)


def install(rules) -> None:
    if not any(sig.rule_id == RULE_ID for sig in rules.signatures):
        rules.add_signature(RULE_ID, AttackType.ABNORMAL, TRAP_REGEX, 0.95,
                            "Request to a honeypot page no real user would visit")


async def setup(ctx: plugin_api.PluginContext) -> None:
    install(ctx.detector.rules)


def usernames(payload: str) -> list[str]:
    """Usernames typed into a fake login form (passwords are deliberately not kept)."""
    _, _, body = payload.partition(" ")
    fields = parse_qs(body)
    return fields.get("log", []) + fields.get("username", [])


def profiles(detections: list[dict]) -> list[dict]:
    by_ip: dict[str, dict] = {}
    for d in detections:
        if RULE_ID not in (d.get("rule_ids") or []):
            continue
        p = by_ip.setdefault(d["src_ip"], {"ip": d["src_ip"], "hits": 0, "paths": [], "usernames": [],
                                           "first_seen": d["ts"], "last_seen": d["ts"], "incident_id": d["incident_id"]})
        p["hits"] += 1
        if d["path"] not in p["paths"]:
            p["paths"].append(d["path"])
        p["usernames"] += [u for u in usernames(d.get("payload") or "") if u not in p["usernames"]]
        p["first_seen"] = min(p["first_seen"], d["ts"])
        p["last_seen"] = max(p["last_seen"], d["ts"])
    return sorted(by_ip.values(), key=lambda p: p["last_seen"], reverse=True)


@router.get("/honeypot")
def honeypot(request: Request):
    return profiles(plugin_api.store(request).detections(limit=5000))
