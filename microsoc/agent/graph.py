"""Multi-agent incident response (LangGraph).

    investigator -> risk_assessor -> planner -+-(needs approval)-> approval (pause) -+
                                              |                                      |
                                              +--------------------------------------+-> responder
    responder -> verifier -> reporter

Each node is a specialised agent with one job, and they share findings through the graph state:

* **Investigator**: gathers context through MCP tools (IP history, IP reputation), plus
  campaign membership from the correlator and the detections' explanations.
* **Risk Assessor**: deterministic, itemised risk score (base + campaign + reputation + repeat
  offences, scaled by learned rule reliability). Flags *uncertain* cases (low confidence,
  model-only evidence, noisy rules, an IP with past false positives); uncertain incidents
  get human review for every containment action, not just blocks.
* **Planner**: LLM (with fallbacks) or playbook; proposes actions with reasoning.
* **approval**: ``interrupt()``; the graph is checkpointed, so it survives restarts.
* **Responder**: executes approved actions via MCP (with retries and a circuit breaker).
* **Verifier**: checks every action took effect; retries a failed one once, and if a block
  still cannot be verified, applies a fallback (strict rate limit) and verifies that.
* **Reporter**: decides the outcome and writes the incident report.

Every agent writes a plain-English ``note`` to the audit trail, which the dashboard shows
as the agents' conversation.

Where it sits: the pipeline (``microsoc/api/pipeline.py``) calls ``ResponseAgent.run`` for a new or escalated
incident, and ``decide`` / ``resume`` when an analyst answers. The app calls ``recover`` at startup and
``rollback`` after a false-positive verdict.

LangGraph is the library that runs these steps as a graph: each node is a function that receives the
shared state and returns the fields it changed. After each step the state is saved (a checkpoint).
Only the Planner uses an LLM; all other nodes are ordinary code.
"""

from __future__ import annotations

import logging
import uuid
from typing import TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from microsoc.adaptive import AdaptiveLearner
from microsoc.agent.planner import CRITICAL_TOOLS, make_plan
from microsoc.agent.risk import assess
from microsoc.agent.tools import ToolClient
from microsoc.agent.verify import verify_action
from microsoc.correlation import Correlator
from microsoc.store import Store

log = logging.getLogger(__name__)
CONTAINMENT_TOOLS = {"block_ip", "rate_limit"}  # actions that affect a visitor (an alert does not)
UNCERTAIN_CONFIDENCE = 0.7  # if even the best detection is below this, a human must look
FALLBACK_RPM = 1  # 1 request per minute is almost a block


# The shared state. Details live in the store; the state mostly carries ids, so checkpoints stay small.
class AgentState(TypedDict, total=False):
    incident_id: int
    context: dict  # findings of the Investigator and Risk Assessor
    uncertain: bool  # True: every containment action needs approval
    planner: str  # who made the plan: an LLM name or "playbook"
    action_ids: list[int]  # all actions of this run
    pending: list[int]  # those waiting for a human
    outcome: str


def build_graph(store: Store, tools: ToolClient, checkpointer, correlator: Correlator, learner: AdaptiveLearner):
    # The nodes are defined inside this function so they can use store, tools etc. without putting them
    # in the state (which must be saveable).
    # note(): one line in the audit trail, shown on the dashboard as the agent talking.
    def note(agent: str, event: str, incident_id: int, text: str, action_id: int | None = None, **details) -> None:
        store.audit(agent, event, incident_id, action_id, note=text, **details)

    # ------------------------------------------------------------------ Investigator
    # Collects facts, decides nothing. A failed lookup is recorded and the run goes on.
    async def investigator(state: AgentState) -> AgentState:
        inc = store.incident(state["incident_id"])
        ip = inc["src_ip"]
        history = await tools.call("ip_history", {"ip": ip})
        reputation = await tools.call("ip_reputation", {"ip": ip})
        campaigns = correlator.campaigns_for(inc["id"])
        dets = store.detections(inc["id"], limit=20)
        sources = sorted({d["source"] for d in dets})
        # dict.fromkeys removes repeated summaries and keeps their order
        explanations = list(dict.fromkeys((d.get("explanation") or {}).get("summary") for d in dets[-5:]
                                          if (d.get("explanation") or {}).get("summary")))[:3]
        earlier = [i for i in history.get("incidents", []) if i["id"] != inc["id"]]
        # findings = sentences for the note; context = data for the next agents
        findings = [f"{inc['detection_count']} detection(s) from {ip} via {', '.join(sources) or 'n/a'}"]
        if reputation.get("ok"):
            findings.append(f"reputation {reputation.get('score', 0)}/100 ({reputation.get('source')}: "
                            f"{reputation.get('details')})")
        else:
            findings.append(f"reputation lookup failed: {reputation.get('error')}")
        if earlier:
            findings.append(f"{len(earlier)} earlier incident(s) from this IP "
                            f"({', '.join(sorted({i['attack_type'] for i in earlier}))})")
        for c in campaigns:
            findings.append(f"campaign: {c['description']}")
        context = {
            "history": {"earlier_incidents": len(earlier), "attack_types": history.get("attack_types", []),
                        "first_seen": history.get("first_seen")} if history.get("ok") else None,
            "reputation": {k: reputation.get(k) for k in ("score", "source", "details")} if reputation.get("ok") else None,
            "campaigns": [{k: c[k] for k in ("id", "kind", "description", "ips", "attack_types")} for c in campaigns],
            "explanations": explanations,
            "sources": sources,
            # Leading underscore: for the risk score only, the Planner node strips it from what the LLM sees
            "_history_raw": history if history.get("ok") else None,
        }
        note("investigator", "investigation_done", inc["id"], "; ".join(findings) + ".",
             reputation=context["reputation"], campaigns=[c["id"] for c in campaigns], earlier_incidents=len(earlier))
        return {"context": context}

    # ------------------------------------------------------------------ Risk Assessor
    # Scores the incident and decides whether a human must check every containment action.
    async def risk_assessor(state: AgentState) -> AgentState:
        inc = store.incident(state["incident_id"])
        ctx = dict(state.get("context") or {})
        reliability = learner.incident_reliability(inc["id"])
        result = assess(inc, campaigns=ctx.get("campaigns"), reputation=ctx.get("reputation"),
                        history=ctx.get("_history_raw"), reliability=reliability)
        store.update_incident(inc["id"], risk_score=result["score"], severity=result["severity"])

        # Any one of these reasons makes the case uncertain
        reasons = []
        if inc["max_confidence"] < UNCERTAIN_CONFIDENCE:
            reasons.append(f"low detector confidence ({inc['max_confidence']:.2f})")
        if ctx.get("sources") == ["lstm"]:
            reasons.append("only the model flagged it, no rule confirms")
        if reliability < 0.75:  # learned from analyst verdicts, see microsoc/adaptive.py
            reasons.append(f"rules involved are often false positives ({reliability:.0%} reliable)")
        if learner.needs_review(inc["src_ip"]):
            reasons.append("analysts marked this IP as a false positive before")
        uncertain = bool(reasons)
        ctx.update(risk_breakdown=result["breakdown"], uncertain=uncertain, uncertain_reasons=reasons)
        text = f"Risk {result['score']}/100 ({result['severity']}): " + "; ".join(
            f"{p['factor']} {'+' if p['points'] >= 0 else ''}{p['points']}" for p in result["breakdown"])
        note("risk_assessor", "risk_assessed", inc["id"], text + ".", risk_score=result["score"],
             severity=result["severity"], breakdown=result["breakdown"])
        if uncertain:
            note("risk_assessor", "routed_to_human", inc["id"],
                 "Uncertain case, every containment action needs analyst approval: " + "; ".join(reasons) + ".")
        return {"context": ctx, "uncertain": uncertain}

    # ------------------------------------------------------------------ Planner
    # Turns the plan into stored actions and decides for each one whether it needs approval.
    async def planner(state: AgentState) -> AgentState:
        inc = store.incident(state["incident_id"])
        ctx = {k: v for k, v in (state.get("context") or {}).items() if not k.startswith("_")}
        plan_, planner_name = await make_plan(inc, store.detections(inc["id"], limit=20), ctx)
        store.update_incident(inc["id"], summary=plan_.summary, reasoning=plan_.reasoning)
        action_ids, pending = [], []
        for act in plan_.actions:
            # block_ip always; rate_limit only if uncertain; send_alert never
            needs = act.tool in CRITICAL_TOOLS or (state.get("uncertain") and act.tool in CONTAINMENT_TOOLS)
            aid = store.add_action(inc["id"], act.tool, act.args, act.why, requires_approval=needs)
            action_ids.append(aid)
            if needs:
                pending.append(aid)
            store.audit("planner", "action_proposed", inc["id"], aid, tool=act.tool, args=act.args,
                        why=act.why, requires_approval=needs, planner=planner_name)
        note("planner", "plan_ready", inc["id"],
             f"Plan by {planner_name}: " + ", ".join(a.tool for a in plan_.actions) + f". {plan_.reasoning}")
        if pending:
            store.update_incident(inc["id"], status="awaiting_approval")
            store.audit("planner", "approval_requested", inc["id"], pending=pending)
        return {"planner": planner_name, "action_ids": action_ids, "pending": pending}

    # Conditional edge: skip the pause if nothing needs approval
    def route_after_plan(state: AgentState) -> str:
        return "approval" if state.get("pending") else "responder"

    async def approval(state: AgentState) -> AgentState:
        # Pauses here. Decisions are written to the store by the API; resume once all are made.
        interrupt({"incident_id": state["incident_id"], "pending_action_ids": state["pending"]})
        store.update_incident(state["incident_id"], status="open")
        return {"pending": []}

    # ------------------------------------------------------------------ Responder
    # Calls the MCP tool of one stored action and saves its answer.
    async def run_action(aid: int, actor: str = "responder") -> None:
        act = store.action(aid)
        result = await tools.call(act["tool"], act["args"])
        store.update_action(aid, status="executed" if result.get("ok") else "failed", result=result)
        store.audit(actor, "action_executed" if result.get("ok") else "action_failed",
                    act["incident_id"], aid, tool=act["tool"], result=result)

    # Runs approved actions only: rejected ones are skipped, and after a crash the ones already done are too.
    async def responder(state: AgentState) -> AgentState:
        for aid in state["action_ids"]:
            if store.action(aid)["status"] == "approved":
                await run_action(aid)
        return {}

    # ------------------------------------------------------------------ Verifier
    # Checks every action; failed ones get one retry, and an unverified block gets the fallback.
    async def verifier(state: AgentState) -> AgentState:
        action_ids = list(state["action_ids"])
        for aid in list(action_ids):
            act = store.action(aid)
            # Skip actions that never ran (e.g. rejected)
            if act["status"] not in ("executed", "failed") or act["status"] == "failed" and not act.get("result"):
                continue
            check = await verify_action(tools, act) if act["status"] == "executed" else {
                "verified": False, "reason": (act.get("result") or {}).get("error", "execution failed")}
            if not check["verified"]:
                # 1) retry once
                note("verifier", "retrying_action", act["incident_id"],
                     f"{act['tool']} not verified ({check.get('check') or check.get('reason')}); retrying once.", aid)
                await run_action(aid, actor="verifier")
                act = store.action(aid)
                if act["status"] == "executed":
                    check = await verify_action(tools, act)
                    check["retried"] = True
            store.update_action(aid, status="verified" if check["verified"] else "failed", verification=check)
            store.audit("verifier", "action_verified" if check["verified"] else "verification_failed",
                        act["incident_id"], aid, tool=act["tool"], **check)
            # 2) a block that still can't be verified gets a fallback containment
            if not check["verified"] and act["tool"] == "block_ip":
                ip = act["args"]["ip"]
                fid = store.add_action(act["incident_id"], "rate_limit", {"ip": ip, "requests_per_minute": FALLBACK_RPM},
                                       f"Fallback: block of {ip} could not be verified, throttle to "
                                       f"{FALLBACK_RPM} req/min instead.", requires_approval=False)
                note("verifier", "fallback_action", act["incident_id"],
                     f"Block failed verification twice; applying fallback rate limit ({FALLBACK_RPM}/min).", fid)
                await run_action(fid, actor="verifier")
                fb = store.action(fid)
                fcheck = await verify_action(tools, fb) if fb["status"] == "executed" else {
                    "verified": False, "reason": "fallback execution failed"}
                store.update_action(fid, status="verified" if fcheck["verified"] else "failed", verification=fcheck)
                store.audit("verifier", "action_verified" if fcheck["verified"] else "verification_failed",
                            act["incident_id"], fid, tool="rate_limit", **fcheck)
                action_ids.append(fid)
        return {"action_ids": action_ids}

    # ------------------------------------------------------------------ Reporter
    # Sets the final incident status and stores the report.
    async def reporter(state: AgentState) -> AgentState:
        inc_id = state["incident_id"]
        acts = [store.action(a) for a in state["action_ids"]]
        # A failed action does not count as failure if some containment was verified
        failed = [a for a in acts if a["status"] == "failed" and not any(
            b["status"] == "verified" and b["tool"] in CONTAINMENT_TOOLS for b in acts)]
        contained = [a for a in acts if a["tool"] in CONTAINMENT_TOOLS and a["status"] == "verified"]
        if failed:
            outcome = "action_failed"
        elif any(a["tool"] == "block_ip" for a in contained):
            outcome = "mitigated"  # attacker blocked
        # only the verifier's fallback rate limit is in place
        elif any(a["status"] == "verified" and a["requires_approval"] == 0 and "Fallback" in (a["reasoning"] or "")
                 for a in contained):
            outcome = "contained"
        else:
            outcome = "open"  # alert / rate limit only: keep watching, escalation re-runs the agents
        store.update_incident(inc_id, status=outcome)
        report = await tools.call("create_incident_report", {"incident_id": inc_id})
        if report.get("ok"):
            store.update_incident(inc_id, report=report["report"])
        note("reporter", "run_finished", inc_id,
             f"Outcome: {outcome}. Contained by: {', '.join(a['tool'] for a in contained) or 'nothing yet'}"
             + (f"; failed: {', '.join(a['tool'] for a in failed)}" if failed else "") + ". Report written.",
             outcome=outcome, contained=[a["tool"] for a in contained], failed=[a["tool"] for a in failed])
        return {"outcome": outcome}

    # Wire the nodes together in the order shown at the top of this file
    g = StateGraph(AgentState)
    for name, fn in [("investigator", investigator), ("risk_assessor", risk_assessor), ("planner", planner),
                     ("approval", approval), ("responder", responder), ("verifier", verifier), ("reporter", reporter)]:
        g.add_node(name, fn)
    g.add_edge(START, "investigator")
    g.add_edge("investigator", "risk_assessor")
    g.add_edge("risk_assessor", "planner")
    g.add_conditional_edges("planner", route_after_plan, {"approval": "approval", "responder": "responder"})
    g.add_edge("approval", "responder")
    g.add_edge("responder", "verifier")
    g.add_edge("verifier", "reporter")
    g.add_edge("reporter", END)
    return g.compile(checkpointer=checkpointer)  # the checkpointer saves the state, so a pause survives a restart


class ResponseAgent:
    """Runs the agent team for an incident, resumes it after human decisions, recovers after restarts."""

    def __init__(self, store: Store, checkpointer, tools: ToolClient | None = None,
                 correlator: Correlator | None = None, learner: AdaptiveLearner | None = None):
        self.store = store
        self.tools = tools or ToolClient(store)
        self.correlator = correlator or Correlator(store)
        self.learner = learner or AdaptiveLearner(store)
        self.graph = build_graph(store, self.tools, checkpointer, self.correlator, self.learner)
        self._threads: dict[int, str] = {}  # incident -> its latest run (LangGraph calls a run a "thread")

    def _config(self, thread_id: str) -> dict:
        """LangGraph setting that says which saved run to use."""
        return {"configurable": {"thread_id": thread_id}}

    async def run(self, incident_id: int) -> dict:
        """Start a new run for an incident. Returns when it is finished or paused for approval."""
        # A new id per run, because an escalated incident can run more than once
        thread_id = f"incident-{incident_id}-{uuid.uuid4().hex[:8]}"
        self._threads[incident_id] = thread_id
        self.store.update_incident(incident_id, agent_thread=thread_id)
        self.store.audit("agent", "run_started", incident_id, thread_id=thread_id)
        # durability="sync": persist every step before moving on, so an approval that
        # arrives milliseconds after the pause resumes from the right checkpoint.
        return await self.graph.ainvoke({"incident_id": incident_id}, self._config(thread_id), durability="sync")

    def decide(self, action_id: int, approve: bool, analyst: str, note: str = "") -> dict:
        """Record an analyst decision. Returns the action; does not resume the graph."""
        act = self.store.action(action_id)
        if act is None or act["status"] != "awaiting_approval":
            raise ValueError(f"action {action_id} is not awaiting approval")
        status = "approved" if approve else "rejected"
        self.store.update_action(action_id, status=status, decided_by=analyst)
        self.store.audit("analyst", f"action_{status}", act["incident_id"], action_id,
                         analyst=analyst, note=note, tool=act["tool"], args=act["args"])
        return self.store.action(action_id)

    def ready_to_resume(self, incident_id: int) -> bool:
        """True once no action of this incident is waiting for a decision."""
        return not self.store.actions(incident_id, status="awaiting_approval")

    def _thread(self, incident_id: int) -> str:
        """Id of the latest run: from memory, or from the database after a restart."""
        inc = self.store.incident(incident_id)
        thread_id = self._threads.get(incident_id) or (inc or {}).get("agent_thread")
        if not thread_id:
            raise ValueError(f"no paused run for incident {incident_id}")
        return thread_id

    async def resume(self, incident_id: int) -> dict:
        """Continue a paused run from its checkpoint, right after the approval pause."""
        return await self.graph.ainvoke(Command(resume=True), self._config(self._thread(incident_id)),
                                        durability="sync")

    async def recover(self) -> list[int]:
        """After a restart: finish runs that were interrupted mid-way, and resume paused runs
        whose approvals were all decided while the backend was down."""
        recovered = []
        for inc in self.store.incidents(limit=500):
            if inc["status"] not in ("open", "awaiting_approval") or not inc.get("agent_thread"):
                continue
            cfg = self._config(inc["agent_thread"])
            snapshot = await self.graph.aget_state(cfg)
            if not snapshot.next:  # no next node: that run had already finished
                continue
            waiting = snapshot.interrupts or "approval" in snapshot.next
            if waiting and not self.ready_to_resume(inc["id"]):
                continue  # still waiting for the analyst: nothing to do
            self.store.audit("agent", "run_recovered", inc["id"], next=list(snapshot.next))
            # Paused at approval: answer the interrupt. Crashed in between: None = go on from the checkpoint.
            await self.graph.ainvoke(Command(resume=True) if waiting else None, cfg, durability="sync")
            recovered.append(inc["id"])
        return recovered

    async def rollback(self, incident_id: int, analyst: str, note: str = "") -> list[dict]:
        """Undo containment for a false positive (unblock / remove rate limit) via MCP."""
        undone = []
        for act in self.store.actions(incident_id):
            if act["status"] not in ("verified", "executed") or act["tool"] not in CONTAINMENT_TOOLS:
                continue
            tool = "unblock_ip" if act["tool"] == "block_ip" else "remove_rate_limit"
            result = await self.tools.call(tool, {"ip": act["args"]["ip"]})
            self.store.update_action(act["id"], status="rolled_back" if result.get("ok") else act["status"])
            self.store.audit("analyst" if result.get("ok") else "agent", "action_rolled_back" if result.get("ok")
                             else "rollback_failed", incident_id, act["id"], tool=tool, result=result,
                             analyst=analyst, note=note)
            undone.append({"action_id": act["id"], "tool": tool, "result": result})
        self.store.update_incident(incident_id, status="false_positive")
        return undone
