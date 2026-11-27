"""LangGraph response agent.

    assess → plan ─┬─(needs approval)→ approval ⏸ → execute → verify → finalize
                   └──────────────────────────────→ execute → verify → finalize

``approval`` pauses the run with ``interrupt()``. The graph state is checkpointed, so
the run survives a restart and resumes once the analyst has decided every pending action.
"""

from __future__ import annotations

import logging
import uuid
from typing import TypedDict

from langgraph.graph import END, START, StateGraph
from langgraph.types import Command, interrupt

from microsoc.agent.planner import CRITICAL_TOOLS, make_plan
from microsoc.agent.risk import risk_score, severity_for
from microsoc.agent.tools import ToolClient
from microsoc.agent.verify import verify_action
from microsoc.store import Store

log = logging.getLogger(__name__)
CONTAINMENT_TOOLS = {"block_ip", "rate_limit"}


class AgentState(TypedDict, total=False):
    incident_id: int
    planner: str
    action_ids: list[int]
    pending: list[int]
    outcome: str


def build_graph(store: Store, tools: ToolClient, checkpointer):
    async def assess(state: AgentState) -> AgentState:
        inc = store.incident(state["incident_id"])
        score = risk_score(inc["attack_type"], inc["max_confidence"], inc["detection_count"])
        sev = severity_for(score)
        store.update_incident(inc["id"], risk_score=score, severity=sev)
        store.audit("agent", "risk_assessed", inc["id"], risk_score=score, severity=sev)
        return {}

    async def plan(state: AgentState) -> AgentState:
        inc = store.incident(state["incident_id"])
        plan_, planner = await make_plan(inc, store.detections(inc["id"], limit=20))
        store.update_incident(inc["id"], summary=plan_.summary, reasoning=plan_.reasoning)
        action_ids, pending = [], []
        for act in plan_.actions:
            needs = act.tool in CRITICAL_TOOLS
            aid = store.add_action(inc["id"], act.tool, act.args, act.why, requires_approval=needs)
            action_ids.append(aid)
            if needs:
                pending.append(aid)
            store.audit("agent", "action_proposed", inc["id"], aid, tool=act.tool, args=act.args,
                        why=act.why, requires_approval=needs, planner=planner)
        if pending:
            store.update_incident(inc["id"], status="awaiting_approval")
            store.audit("agent", "approval_requested", inc["id"], pending=pending)
        return {"planner": planner, "action_ids": action_ids, "pending": pending}

    def route_after_plan(state: AgentState) -> str:
        return "approval" if state.get("pending") else "execute"

    async def approval(state: AgentState) -> AgentState:
        # Pauses here. Decisions are written to the store by the API; resume once all are made.
        interrupt({"incident_id": state["incident_id"], "pending_action_ids": state["pending"]})
        store.update_incident(state["incident_id"], status="open")
        return {"pending": []}

    async def execute(state: AgentState) -> AgentState:
        for aid in state["action_ids"]:
            act = store.action(aid)
            if act["status"] != "approved":
                continue
            result = await tools.call(act["tool"], act["args"])
            store.update_action(aid, status="executed" if result.get("ok") else "failed", result=result)
            store.audit("agent", "action_executed" if result.get("ok") else "action_failed",
                        act["incident_id"], aid, tool=act["tool"], result=result)
        return {}

    async def verify(state: AgentState) -> AgentState:
        for aid in state["action_ids"]:
            act = store.action(aid)
            if act["status"] != "executed":
                continue
            check = await verify_action(tools, act)
            store.update_action(aid, status="verified" if check["verified"] else "failed", verification=check)
            store.audit("verifier", "action_verified" if check["verified"] else "verification_failed",
                        act["incident_id"], aid, tool=act["tool"], **check)
        return {}

    async def finalize(state: AgentState) -> AgentState:
        acts = [store.action(a) for a in state["action_ids"]]
        failed = [a for a in acts if a["status"] == "failed"]
        contained = [a for a in acts if a["tool"] in CONTAINMENT_TOOLS and a["status"] == "verified"]
        blocked = any(a["tool"] == "block_ip" for a in contained)
        if failed:
            outcome = "action_failed"
        elif blocked:
            outcome = "mitigated"
        else:
            outcome = "open"  # alert / rate limit only: keep watching, escalation re-runs the agent
        store.update_incident(state["incident_id"], status=outcome)
        store.audit("agent", "run_finished", state["incident_id"], outcome=outcome,
                    contained=[a["tool"] for a in contained], failed=[a["tool"] for a in failed])
        return {"outcome": outcome}

    g = StateGraph(AgentState)
    for name, fn in [("assess", assess), ("plan", plan), ("approval", approval),
                     ("execute", execute), ("verify", verify), ("finalize", finalize)]:
        g.add_node(name, fn)
    g.add_edge(START, "assess")
    g.add_edge("assess", "plan")
    g.add_conditional_edges("plan", route_after_plan, {"approval": "approval", "execute": "execute"})
    g.add_edge("approval", "execute")
    g.add_edge("execute", "verify")
    g.add_edge("verify", "finalize")
    g.add_edge("finalize", END)
    return g.compile(checkpointer=checkpointer)


class ResponseAgent:
    """Runs the graph for an incident and resumes it after human decisions."""

    def __init__(self, store: Store, checkpointer, tools: ToolClient | None = None):
        self.store = store
        self.tools = tools or ToolClient(store)
        self.graph = build_graph(store, self.tools, checkpointer)
        self._threads: dict[int, str] = {}

    def _config(self, thread_id: str) -> dict:
        return {"configurable": {"thread_id": thread_id}}

    async def run(self, incident_id: int) -> dict:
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
        return not self.store.actions(incident_id, status="awaiting_approval")

    async def resume(self, incident_id: int) -> dict:
        inc = self.store.incident(incident_id)
        thread_id = self._threads.get(incident_id) or (inc or {}).get("agent_thread")
        if not thread_id:
            raise ValueError(f"no paused run for incident {incident_id}")
        return await self.graph.ainvoke(Command(resume=True), self._config(thread_id), durability="sync")
