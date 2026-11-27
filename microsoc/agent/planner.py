"""Response planning.

An LLM (Llama 3.3 70B on Groq, if ``GROQ_API_KEY`` is set) reads the incident and
evidence and proposes actions with reasoning. The plan is forced into a Pydantic schema
and then checked in code: only allow-listed tools, and only against the incident's own
source IP. If no LLM is configured, or the call fails, a deterministic playbook is used.
"""

from __future__ import annotations

import json
import logging
import os
from typing import Literal

from pydantic import BaseModel, Field

log = logging.getLogger(__name__)

ALLOWED_TOOLS = ("send_alert", "rate_limit", "block_ip")
CRITICAL_TOOLS = {"block_ip"}  # always require human approval
GROQ_MODEL = os.environ.get("MICROSOC_LLM_MODEL", "llama-3.3-70b-versatile")


class PlannedAction(BaseModel):
    tool: Literal["send_alert", "rate_limit", "block_ip"]
    args: dict = Field(description="Arguments for the tool")
    why: str = Field(description="One sentence on why this action is needed")


class ResponsePlan(BaseModel):
    summary: str = Field(description="2-3 sentence plain-English summary of what happened")
    reasoning: str = Field(description="Evidence-based reasoning for the chosen response")
    actions: list[PlannedAction]


SYSTEM_PROMPT = """You are the response planner of MicroSOC, a security operations center.
Given an incident and its evidence, decide the response. Available tools:
- send_alert(severity, title, message, incident_id): notify the SOC team
- rate_limit(ip, requests_per_minute): throttle an IP
- block_ip(ip, reason, duration_minutes): block an IP (requires human approval)

Rules:
- Always include exactly one send_alert.
- Only act on the incident's source IP.
- Prefer the least disruptive action that contains the threat; block only for high risk or repeated attacks.
- Base reasoning strictly on the evidence given; do not invent facts.
Reply in the requested JSON schema."""


def playbook_plan(incident: dict, detections: list[dict]) -> ResponsePlan:
    ip, kind = incident["src_ip"], incident["attack_type"]
    risk, sev, count = incident["risk_score"], incident["severity"], incident["detection_count"]
    evidence = sorted({e for d in detections for e in (d.get("evidence") or [])})[:4]
    label = {"sqli": "SQL injection", "xss": "cross-site scripting", "brute_force": "brute-force login",
             "abnormal": "abnormal activity"}.get(kind, kind)

    actions = [PlannedAction(
        tool="send_alert",
        args={"severity": sev, "title": f"{label[0].upper()}{label[1:]} from {ip}",
              "message": f"{count} detection(s), risk {risk}/100", "incident_id": incident["id"]},
        why="Notify the SOC team of the incident.",
    )]
    if kind in ("sqli", "xss"):
        if risk >= 70 or count >= 3:
            actions.append(PlannedAction(tool="block_ip", args={"ip": ip, "reason": f"{label} attempts", "duration_minutes": 60},
                                         why=f"Risk {risk}/100 with {count} attempt(s) warrants blocking the source."))
    elif kind == "brute_force":
        actions.append(PlannedAction(tool="rate_limit", args={"ip": ip, "requests_per_minute": 5},
                                     why="Throttling slows password guessing without locking out a real user."))
        if risk >= 75:
            actions.append(PlannedAction(tool="block_ip", args={"ip": ip, "reason": "brute-force login", "duration_minutes": 30},
                                         why="Sustained failed logins at high risk."))
    else:
        actions.append(PlannedAction(tool="rate_limit", args={"ip": ip, "requests_per_minute": 30},
                                     why="Throttle unusual request patterns while investigating."))
        if risk >= 80:
            actions.append(PlannedAction(tool="block_ip", args={"ip": ip, "reason": "abnormal activity", "duration_minutes": 60},
                                         why=f"Risk {risk}/100 is high enough to block."))

    return ResponsePlan(
        summary=f"{count} {label} detection(s) from {ip}; severity {sev} (risk {risk}/100).",
        reasoning="Playbook decision based on: " + ("; ".join(evidence) if evidence else "detector output"),
        actions=actions,
    )


def validate_plan(plan: ResponsePlan, incident: dict) -> ResponsePlan:
    """Drop anything the LLM should not be able to do. Guarantees exactly one alert."""
    ip = incident["src_ip"]
    clean: list[PlannedAction] = []
    seen_alert = False
    for act in plan.actions:
        if act.tool not in ALLOWED_TOOLS:
            continue
        if act.tool == "send_alert":
            if seen_alert:
                continue
            seen_alert = True
            act.args = {
                "severity": incident["severity"],  # severity comes from risk scoring, not the LLM
                "title": str(act.args.get("title", f"{incident['attack_type']} from {ip}"))[:120],
                "message": str(act.args.get("message", plan.summary))[:1000],
                "incident_id": incident["id"],
            }
        else:
            if act.args.get("ip") != ip:
                log.warning("Dropping %s on %s: not the incident IP %s", act.tool, act.args.get("ip"), ip)
                continue
            if act.tool == "rate_limit":
                rpm = int(act.args.get("requests_per_minute", 10))
                act.args = {"ip": ip, "requests_per_minute": max(1, min(rpm, 1000))}
            else:
                mins = int(act.args.get("duration_minutes", 60))
                act.args = {"ip": ip, "reason": str(act.args.get("reason", incident["attack_type"]))[:200],
                            "duration_minutes": max(1, min(mins, 1440))}
        clean.append(act)
    if not seen_alert:
        clean.insert(0, playbook_plan(incident, []).actions[0])
    plan.actions = clean
    return plan


def _llm():
    if not os.environ.get("GROQ_API_KEY"):
        return None
    from langchain_groq import ChatGroq

    return ChatGroq(model=GROQ_MODEL, temperature=0).with_structured_output(ResponsePlan)


async def make_plan(incident: dict, detections: list[dict]) -> tuple[ResponsePlan, str]:
    """Return (validated plan, planner name)."""
    llm = _llm()
    if llm is not None:
        brief = {
            "incident": {k: incident[k] for k in ("id", "src_ip", "attack_type", "severity", "risk_score",
                                                  "detection_count", "max_confidence")},
            "evidence": [{"request": f"{d['method']} {d['payload'][:300]}", "detector": d["source"],
                          "confidence": round(d["confidence"], 2), "findings": d["evidence"]}
                         for d in detections[:8]],
        }
        try:
            plan = await llm.ainvoke([("system", SYSTEM_PROMPT), ("user", json.dumps(brief, default=str))])
            return validate_plan(plan, incident), f"llm:{GROQ_MODEL}"
        except Exception as exc:  # rate limit, network, bad JSON...
            log.warning("LLM planning failed, using playbook: %s", exc)
    return validate_plan(playbook_plan(incident, detections), incident), "playbook"
