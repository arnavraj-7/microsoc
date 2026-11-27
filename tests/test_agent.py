import asyncio
from datetime import datetime, timezone

import pytest
from langgraph.checkpoint.memory import InMemorySaver

from microsoc.agent import verify as verify_mod
from microsoc.agent.graph import ResponseAgent
from microsoc.agent.planner import PlannedAction, ResponsePlan, validate_plan
from microsoc.agent.risk import risk_score, severity_for
from microsoc.detection.types import AttackType, Detection
from microsoc.events import Event
from microsoc.store import Store

IP = "203.0.113.7"


@pytest.fixture(autouse=True)
def no_llm_no_probe(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)

    async def skipped(ip):
        return {"probe": "skipped", "reason": "test"}
    monkeypatch.setattr(verify_mod, "probe_blocked", skipped)


def incident(store, attack=AttackType.SQLI, n=1, conf=0.95):
    inc_id = None
    for _ in range(n):
        ev = Event(datetime.now(timezone.utc), IP, "GET", "/p", "id=1' or 1=1--", status=200)
        inc_id, _ = store.record_detection(Detection(ev, attack, "hybrid", conf, ["SQLI-001"], ["SQLI-001: Tautology"]))
    return inc_id


def test_risk_and_severity():
    assert severity_for(risk_score("sqli", 0.95, 5)) in ("high", "critical")
    assert severity_for(risk_score("abnormal", 0.5, 1)) == "medium"


def test_validate_plan_drops_foreign_ip_and_forces_alert():
    inc = {"id": 1, "src_ip": IP, "attack_type": "sqli", "severity": "high", "risk_score": 80, "detection_count": 2}
    plan = ResponsePlan(summary="s", reasoning="r", actions=[
        PlannedAction(tool="block_ip", args={"ip": "8.8.8.8", "reason": "x"}, why="hallucinated target"),
        PlannedAction(tool="block_ip", args={"ip": IP, "reason": "x", "duration_minutes": 99999}, why="ok"),
    ])
    out = validate_plan(plan, inc)
    tools = [a.tool for a in out.actions]
    assert tools == ["send_alert", "block_ip"]
    assert out.actions[1].args["duration_minutes"] == 1440


def test_low_risk_runs_without_approval():
    store = Store(":memory:")
    inc_id = incident(store, AttackType.XSS, n=1, conf=0.6)
    agent = ResponseAgent(store, InMemorySaver())
    result = asyncio.run(agent.run(inc_id))
    assert "__interrupt__" not in result
    acts = store.actions(inc_id)
    assert [a["tool"] for a in acts] == ["send_alert"] and acts[0]["status"] == "verified"
    assert store.incident(inc_id)["status"] == "open"


def test_block_pauses_for_approval_then_executes_and_verifies():
    store = Store(":memory:")
    inc_id = incident(store, n=4)
    agent = ResponseAgent(store, InMemorySaver())

    async def flow():
        first = await agent.run(inc_id)
        assert "__interrupt__" in first
        assert store.incident(inc_id)["status"] == "awaiting_approval"
        assert not store.is_blocked(IP)  # nothing critical happens before approval
        [pending] = store.actions(inc_id, status="awaiting_approval")
        assert pending["tool"] == "block_ip" and pending["reasoning"]
        agent.decide(pending["id"], approve=True, analyst="tester")
        assert agent.ready_to_resume(inc_id)
        return await agent.resume(inc_id)

    final = asyncio.run(flow())
    assert final["outcome"] == "mitigated"
    assert store.is_blocked(IP)
    assert {a["status"] for a in store.actions(inc_id)} == {"verified"}
    events = [e["event"] for e in store.audit_trail(inc_id)]
    for expected in ("approval_requested", "action_approved", "action_executed", "action_verified", "run_finished"):
        assert expected in events


def test_rejected_block_is_not_executed():
    store = Store(":memory:")
    inc_id = incident(store, n=4)
    agent = ResponseAgent(store, InMemorySaver())

    async def flow():
        await agent.run(inc_id)
        [pending] = store.actions(inc_id, status="awaiting_approval")
        agent.decide(pending["id"], approve=False, analyst="tester", note="false positive")
        return await agent.resume(inc_id)

    final = asyncio.run(flow())
    assert not store.is_blocked(IP)
    assert final["outcome"] == "open"
