"""SOC Copilot: ask MicroSOC questions in plain English.

    "show brute-force attempts in the last hour"
    "which IPs attacked us the most today?"
    "is anything waiting for my approval?"
    "why was incident 12 blocked?"

With an LLM configured (``microsoc/llm.py``) it answers by calling **read-only** query tools (function
calling); it can never change anything. Without one, or if every model fails, a small intent
parser maps the question to the same queries and answers from templates.

Called by ``POST /api/copilot``. Read-only by construction: the LLM is given only the methods named in
``Copilot.TOOLS``, and none of them writes. Their docstrings are the tool descriptions the LLM reads.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from typing import Any

from microsoc import llm as llm_providers
from microsoc.adaptive import AdaptiveLearner
from microsoc.correlation import Correlator
from microsoc.store import Store

log = logging.getLogger(__name__)
TIMEOUT = 25.0  # seconds per model, before the next one is tried
HISTORY_TURNS = 10  # earlier messages of the chat given to the model; older ones are left out
# Attack type -> the words used in answers.
LABEL = {"sqli": "SQL injection", "xss": "XSS", "brute_force": "brute force", "abnormal": "abnormal activity"}
# Offline mode: words that tell which attack type the question is about; the first match wins.
TYPE_WORDS = [("sqli", r"sql|sqli|injection|union"), ("xss", r"xss|cross.?site|script"),
              ("brute_force", r"brute|password|login|credential"), ("abnormal", r"abnormal|scan|travers|flood|probe")]
SYSTEM = """You are the SOC Copilot of MicroSOC, a security operations center. Answer the analyst's question
using ONLY data returned by the tools (call them as needed). Be concise: a direct answer first, then the
key facts (incident ids, IPs, counts, times). If the data does not answer the question, say so.
You cannot take actions; for blocking or approvals point the analyst to the dashboard."""


# One copilot for the whole backend, created in app.py. It keeps no conversation history.
class Copilot:
    def __init__(self, store: Store, correlator: Correlator, learner: AdaptiveLearner):
        self.store, self.correlator, self.learner = store, correlator, learner

    # ------------------------------------------------------------------ read-only tools
    def search_incidents(self, attack_type: str | None = None, status: str | None = None, severity: str | None = None,
                         ip: str | None = None, since_minutes: int | None = None, limit: int = 20) -> list[dict]:
        """Find incidents. attack_type: sqli|xss|brute_force|abnormal. status: open|awaiting_approval|mitigated|
        contained|false_positive|action_failed. severity: low|medium|high|critical."""
        # The limit is capped, so a model cannot pull the whole table into its prompt.
        return self.store.query_incidents(attack_type, status, severity, ip, since_minutes, min(limit, 50))

    def top_attackers(self, since_minutes: int | None = None, limit: int = 5) -> list[dict]:
        """Source IPs with the most detections, optionally within the last N minutes."""
        return self.store.top_attackers(since_minutes, min(limit, 20))

    def incident_details(self, incident_id: int) -> dict:
        """One incident with its agents' notes, actions and sample evidence."""
        inc = self.store.incident(incident_id)
        if inc is None:
            return {"error": f"incident {incident_id} not found"}
        notes = [{"agent": e["actor"], "note": e["details"]["note"]} for e in self.store.audit_trail(incident_id)
                 if (e.get("details") or {}).get("note")]
        # Leave out the long report and cut payloads: the answer needs facts, not the full record.
        return {"incident": {k: v for k, v in inc.items() if k != "report"}, "agent_notes": notes,
                "actions": [{k: a[k] for k in ("tool", "args", "status", "reasoning", "decided_by")}
                            for a in self.store.actions(incident_id)],
                "evidence": [(d.get("explanation") or {}).get("summary") or d["payload"][:200]
                             for d in self.store.detections(incident_id, limit=5)]}

    def pending_approvals(self) -> list[dict]:
        """Actions waiting for an analyst decision."""
        return [{k: a[k] for k in ("id", "incident_id", "tool", "args", "reasoning")}
                for a in self.store.actions(status="awaiting_approval")]

    def campaigns(self) -> list[dict]:
        """Coordinated attacks found by correlation (many IPs one target, one IP many attack types, one subnet)."""
        return self.correlator.analyze()["campaigns"]

    def firewall(self) -> dict:
        """Currently blocked and rate-limited IPs."""
        return {"blocked": self.store.blocked_ips(), "rate_limited": self.store.rate_limits()}

    def overview(self) -> dict:
        """Totals: detections, incidents, open incidents, pending approvals, blocked IPs, by type and severity."""
        return self.store.stats()

    def detector_feedback(self) -> dict:
        """What analysts' feedback has taught the detectors: rule reliability weights, IPs under review."""
        s = self.learner.summary()
        return {"rules": s["rules"], "ips_under_review": s["ips_under_review"], "retraining_samples": s["retraining_samples"]}

    # The only methods the LLM may call.
    TOOLS = ("search_incidents", "top_attackers", "incident_details", "pending_approvals", "campaigns",
             "firewall", "overview", "detector_feedback")

    # ------------------------------------------------------------------ answering
    async def ask(self, question: str, history: list[dict] | None = None) -> dict:
        """Answer one question. ``history``: earlier messages of the chat, [{role, text}], oldest first."""
        # Best model first; the offline parser is the last resort and needs no network.
        for provider, name in llm_providers.model_names():
            try:
                return await asyncio.wait_for(self._ask_llm(question, provider, name, history or []), TIMEOUT)
            except Exception as exc:
                log.warning("copilot LLM %s failed, trying next: %s", name, exc)
        return self._ask_offline(question)

    async def _ask_llm(self, question: str, provider: str, model: str, history: list[dict]) -> dict:
        # Imported here because the offline mode does not need LangChain.
        from langchain_core.messages import AIMessage, HumanMessage, SystemMessage, ToolMessage
        from langchain_core.tools import StructuredTool

        # LangChain reads each method's signature and docstring to describe the tool to the model.
        tools = {name: StructuredTool.from_function(getattr(self, name), name=name) for name in self.TOOLS}
        llm = llm_providers.make_model(provider, model).bind_tools(list(tools.values()))
        # The chat so far comes first, so a follow-up like "block details for the second one" makes sense.
        # Only the text is kept: the lookups of earlier answers are not repeated.
        earlier = [HumanMessage(t["text"]) if t["role"] == "user" else AIMessage(t["text"])
                   for t in history[-HISTORY_TURNS:] if t.get("text")]
        messages: list[Any] = [SystemMessage(SYSTEM), *earlier, HumanMessage(question)]
        used = []
        for _ in range(5):  # at most 5 rounds, so a confused model cannot loop forever
            reply = await llm.ainvoke(messages)
            messages.append(reply)
            # No more lookups wanted: this reply is the answer.
            if not reply.tool_calls:
                return {"answer": _text(reply.content), "mode": f"llm:{model}", "tools_used": used}
            # Run each requested lookup and hand the result back (cut to 6000 characters to save tokens).
            for call in reply.tool_calls:
                fn = tools.get(call["name"])
                result = fn.invoke(call["args"]) if fn else {"error": f"unknown tool {call['name']}"}
                used.append({"tool": call["name"], "args": call["args"]})
                messages.append(ToolMessage(json.dumps(result, default=str)[:6000], tool_call_id=call["id"]))
        return {"answer": "I needed too many lookups to answer that; try a narrower question.",
                "mode": f"llm:{model}", "tools_used": used}

    def _ask_offline(self, question: str) -> dict:
        # Without an LLM: pick out time window, attack type, IP and incident number, then choose one query.
        # The checks go from specific to general; the first that fits answers.
        q = question.lower()
        since = _since_minutes(q)
        attack = next((k for k, pattern in TYPE_WORDS if re.search(pattern, q)), None)
        # Any IPv4 address in the question.
        ip = m.group(0) if (m := re.search(r"\b\d{1,3}(?:\.\d{1,3}){3}\b", q)) else None
        # "incident 12" or "#12".
        inc_no = int(m.group(1)) if (m := re.search(r"incident\s*#?\s*(\d+)|#(\d+)", q)) and m.group(1) else (
            int(m.group(2)) if m and m.group(2) else None)
        window = f" in the last {_fmt_minutes(since)}" if since else ""

        # A named incident beats everything else.
        if inc_no is not None:
            d = self.incident_details(inc_no)
            if "error" in d:
                return _reply(d["error"], "incident_details", d)
            inc = d["incident"]
            lines = [f"Incident #{inc['id']}: {LABEL.get(inc['attack_type'], inc['attack_type'])} from {inc['src_ip']}, "
                     f"{inc['severity']} (risk {inc['risk_score']}/100), status {inc['status']}."]
            lines += [f"{n['agent']}: {n['note']}" for n in d["agent_notes"][-4:]]
            return _reply("\n".join(lines), "incident_details", d)
        # Approvals.
        if re.search(r"approv|pending|waiting|decide", q):
            p = self.pending_approvals()
            text = (f"{len(p)} action(s) waiting for approval: " + "; ".join(
                f"#{a['id']} {a['tool']} {a['args'].get('ip', '')} (incident {a['incident_id']})" for a in p[:8])
                if p else "Nothing is waiting for your approval.")
            return _reply(text, "pending_approvals", p)
        # Campaigns.
        if re.search(r"campaign|coordinat|distributed|together|same subnet", q):
            c = self.campaigns()
            text = (f"{len(c)} campaign(s): " + "; ".join(x["description"] for x in c[:6])) if c else \
                "No coordinated campaigns in the last 30 minutes."
            return _reply(text, "campaigns", c)
        # Ranking of attackers.
        if re.search(r"\b(top|most|worst|which ips?|who)\b", q):
            t = self.top_attackers(since)
            text = (f"Top attackers{window}: " + "; ".join(
                f"{r['src_ip']} ({r['detections']} detections: {r['types']})" for r in t)) if t else \
                f"No attacks seen{window}."
            return _reply(text, "top_attackers", t)
        # Firewall state, unless an attack type is named ("blocked SQL injections" is an incident search).
        if re.search(r"block|firewall|rate.?limit|throttl", q) and not attack:
            f = self.firewall()
            text = (f"{len(f['blocked'])} blocked IP(s): {', '.join(b['ip'] for b in f['blocked']) or 'none'}; "
                    f"{len(f['rate_limited'])} rate-limited: "
                    f"{', '.join(r['ip'] + ' (' + str(r['requests_per_minute']) + '/min)' for r in f['rate_limited']) or 'none'}.")
            return _reply(text, "firewall", f)
        # What analyst feedback taught.
        if re.search(r"false positive|feedback|learn|reliab|noisy", q):
            fb = self.detector_feedback()
            weak = [r for r in fb["rules"] if r["weight"] < 1]
            text = (f"{len(fb['rules'])} rule(s) have feedback; least reliable: " + ", ".join(
                f"{r['rule_id']} {r['weight']:.0%}" for r in weak[:5]) if weak else
                "No rule has been marked as a false positive yet.") + \
                f" {fb['retraining_samples']} labelled payload(s) queued for retraining."
            return _reply(text, "detector_feedback", fb)
        # Totals.
        if re.search(r"how many|count|stats|summary|overview|status", q) and not attack and not ip:
            s = self.overview()
            text = (f"{s['detections']} detections in {s['incidents']} incidents; {s['open_incidents']} open, "
                    f"{s['pending_approvals']} awaiting approval, {s['blocked_ips']} IP(s) blocked. By type: "
                    + ", ".join(f"{LABEL.get(k, k)} {v}" for k, v in s["by_attack_type"].items()) + ".")
            return _reply(text, "overview", s)

        # Nothing more specific: search incidents with whatever filters the question gave.
        rows = self.search_incidents(attack_type=attack, ip=ip, since_minutes=since)
        what = LABEL.get(attack, "security") + " incidents" if attack else "incidents"
        if ip:
            what += f" from {ip}"
        if not rows:
            return _reply(f"No {what}{window}.", "search_incidents", rows)
        text = f"{len(rows)} {what}{window}: " + "; ".join(
            f"#{r['id']} {r['src_ip']} {r['severity']} ({r['status']}, {r['detection_count']} detections)"
            for r in rows[:10])
        return _reply(text, "search_incidents", rows)


def _text(content) -> str:
    """Gemini returns a list of content blocks, Groq a plain string."""
    if isinstance(content, str):
        return content
    return "".join(b if isinstance(b, str) else b.get("text", "") for b in content)


# Offline answer in the same shape as an LLM answer, plus the raw data behind it.
def _reply(answer: str, tool: str, data) -> dict:
    return {"answer": answer, "mode": "offline", "tools_used": [{"tool": tool}], "data": data}


# Time window in minutes: "last 2 hours" = 120, "past day" and "today" = 1440, else None (all time).
def _since_minutes(q: str) -> int | None:
    m = re.search(r"(?:last|past)\s+(\d+)?\s*(minute|min|hour|hr|day)s?", q)
    if m:
        n = int(m.group(1) or 1)
        return n * {"minute": 1, "min": 1, "hour": 60, "hr": 60, "day": 1440}[m.group(2)]
    if "today" in q:
        return 1440
    return None


# Minutes as words for the answer: 60 = hour, 120 = 2 hours, 1440 = day.
def _fmt_minutes(m: int) -> str:
    if m % 1440 == 0:
        return f"{m // 1440} day(s)" if m > 1440 else "day"
    if m % 60 == 0:
        return f"{m // 60} hours" if m > 60 else "hour"
    return f"{m} minutes"
