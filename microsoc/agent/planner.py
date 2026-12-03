"""Response planning.

An LLM (Gemini on Vertex AI or Llama on Groq, see ``microsoc/llm.py``) reads the incident and
evidence and proposes actions with reasoning. The plan is forced into a Pydantic schema
and then checked in code: only allow-listed tools, and only against the incident's own
source IP. If no LLM is configured, or the call fails, a deterministic playbook is used.

Who calls it: the Planner node in ``graph.py`` calls ``make_plan``. The plan becomes actions in the store;
those that need approval wait for a human, the rest go to the Responder.

Why the checks matter: the evidence contains request text written by the attacker, who could try to
give the LLM orders. So the LLM only proposes; code decides what is allowed.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from typing import Literal

from pydantic import BaseModel, Field

from microsoc import llm as llm_providers

log = logging.getLogger(__name__)

# The only tools a plan may use. Undo tools are left out: only an analyst verdict triggers them.
ALLOWED_TOOLS = ("send_alert", "rate_limit", "block_ip")
CRITICAL_TOOLS = {"block_ip"}  # always require human approval
# Seconds to wait for one model before trying the next
LLM_TIMEOUT = float(os.environ.get("MICROSOC_LLM_TIMEOUT", "20"))


# The two classes below are the JSON shape the LLM must answer in. Their Field descriptions are sent to it.
# No class docstrings on purpose: they would become part of that schema and so of the LLM input.
# PlannedAction: one step of the plan (which tool, with what arguments, and why).
class PlannedAction(BaseModel):
    tool: Literal["send_alert", "rate_limit", "block_ip"]
    args: dict = Field(description="Arguments for the tool")
    why: str = Field(description="One sentence on why this action is needed")


# ResponsePlan: the whole answer (what happened, why this response, and the steps).
class ResponsePlan(BaseModel):
    summary: str = Field(description="2-3 sentence plain-English summary of what happened")
    reasoning: str = Field(description="Evidence-based reasoning for the chosen response")
    actions: list[PlannedAction]


# Fixed instructions for the LLM. They guide it; the real limits are enforced in validate_plan.
SYSTEM_PROMPT = """You are the response planner of MicroSOC, a security operations center.
Given an incident and its evidence, decide the response. Available tools:
- send_alert(severity, title, message, incident_id): notify the SOC team
- rate_limit(ip, requests_per_minute): throttle an IP
- block_ip(ip, reason, duration_minutes): block an IP (requires human approval)

The "investigation" section comes from the Investigator and Risk Assessor agents: IP reputation,
earlier incidents from the same IP, campaigns this incident belongs to (several IPs on one target,
one IP using several attack types, one subnet) and the risk breakdown. If "uncertain" is true, a
human reviews every containment action, so propose what you would do and say what is uncertain.

Rules:
- Always include exactly one send_alert.
- Only act on the incident's source IP.
- Prefer the least disruptive action that contains the threat; block only for high risk, repeated
  attacks, bad reputation or campaign membership.
- Base reasoning strictly on the evidence given; cite it (rule ids, model output, reputation). Do not invent facts.
Reply in the requested JSON schema."""


def playbook_plan(incident: dict, detections: list[dict]) -> ResponsePlan:
    """Fixed response rules, used when no LLM answers.

    Always one alert, then by attack type:
    sqli / xss: block 60 min from risk 70 or 3 detections.
    brute_force: rate limit 5/min, plus block 30 min from risk 75.
    abnormal: rate limit 30/min, plus block 60 min from risk 80.
    """
    ip, kind = incident["src_ip"], incident["attack_type"]
    risk, sev, count = incident["risk_score"], incident["severity"], incident["detection_count"]
    # Up to 4 different evidence lines, quoted in the reasoning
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
    # Throttle first: a block could lock out a real user who shares the IP or forgot the password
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

    # Quote the explanation of the last detection in the list that has one
    why = next(((d.get("explanation") or {}).get("summary") for d in reversed(detections)
                if (d.get("explanation") or {}).get("summary")), None)
    return ResponsePlan(
        summary=f"{count} {label} detection(s) from {ip}; severity {sev} (risk {risk}/100).",
        reasoning=(why + " " if why else "") + "Playbook decision based on: "
        + ("; ".join(evidence) if evidence else "detector output"),
        actions=actions,
    )


def validate_plan(plan: ResponsePlan, incident: dict) -> ResponsePlan:
    """Drop anything the LLM should not be able to do. Guarantees exactly one alert."""
    ip = incident["src_ip"]
    # Arguments are rebuilt from scratch, so unexpected extra ones from the LLM are dropped.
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
            # A wrong IP (mistake or trick) must never be blocked
            if act.args.get("ip") != ip:
                log.warning("Dropping %s on %s: not the incident IP %s", act.tool, act.args.get("ip"), ip)
                continue
            if act.tool == "rate_limit":
                rpm = int(act.args.get("requests_per_minute", 10))
                # Keep numbers in a sane range: 1-1000 requests per minute, block for 1 minute to 24 hours
                act.args = {"ip": ip, "requests_per_minute": max(1, min(rpm, 1000))}
            else:
                mins = int(act.args.get("duration_minutes", 60))
                act.args = {"ip": ip, "reason": str(act.args.get("reason", incident["attack_type"]))[:200],
                            "duration_minutes": max(1, min(mins, 1440))}
        clean.append(act)
    if not seen_alert:  # the LLM forgot the alert: add the playbook's
        clean.insert(0, playbook_plan(incident, []).actions[0])
    plan.actions = clean
    return plan


def _llms() -> list[tuple[str, object]]:
    """Configured models, best first, forced to answer with a ResponsePlan."""
    out = []
    for provider, name in llm_providers.model_names():
        try:
            out.append((name, llm_providers.make_model(provider, name).with_structured_output(ResponsePlan)))
        except Exception as exc:  # missing package or credentials
            log.warning("LLM %s not available: %s", name, exc)
    return out


# Plans already made by an LLM in this process, reused for the same situation (see the key in make_plan)
_plan_cache: dict[str, ResponsePlan] = {}


async def make_plan(incident: dict, detections: list[dict], context: dict | None = None) -> tuple[ResponsePlan, str]:
    """Return (validated plan, planner name). Tries each LLM, then the playbook."""
    context = context or {}
    # Everything the LLM gets to see. Payloads come from the store, so passwords are already hidden.
    brief = {
        "incident": {k: incident[k] for k in ("id", "src_ip", "attack_type", "severity", "risk_score",
                                              "detection_count", "max_confidence")},
        "investigation": {k: context.get(k) for k in ("reputation", "history", "campaigns", "risk_breakdown",
                                                      "uncertain", "uncertain_reasons")},
        "evidence": [{"request": f"{d['method']} {d['payload'][:300]}", "detector": d["source"],
                      "confidence": round(d["confidence"], 2), "findings": d["evidence"],
                      "explanation": (d.get("explanation") or {}).get("summary")}
                     for d in detections[:8]],
    }
    # "Same situation" = same IP, attack type, severity, campaign yes/no and detection count in steps of 5
    key = json.dumps([brief["incident"]["src_ip"], incident["attack_type"], incident["severity"],
                      incident["detection_count"] // 5, bool(context.get("campaigns"))], default=str)
    if key in _plan_cache:  # same situation as a plan made moments ago: don't spend another LLM call
        cached = _plan_cache[key].model_copy(deep=True)
        return validate_plan(cached, incident), "llm:cached"

    for name, llm in _llms():
        try:
            plan = await asyncio.wait_for(
                llm.ainvoke([("system", SYSTEM_PROMPT), ("user", json.dumps(brief, default=str))]), LLM_TIMEOUT)
            _plan_cache[key] = plan.model_copy(deep=True)
            if len(_plan_cache) > 256:  # drop the oldest entry so the cache cannot grow forever
                _plan_cache.pop(next(iter(_plan_cache)))
            return validate_plan(plan, incident), f"llm:{name}"
        except Exception as exc:  # timeout, rate limit, network, bad JSON...
            log.warning("LLM %s failed, trying next planner: %s", name, exc)
    return validate_plan(playbook_plan(incident, detections), incident), "playbook"
