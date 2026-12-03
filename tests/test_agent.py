"""The agent team (microsoc/agent): risk, plan checks, approval, execution, verification, fallback, recovery.

No LLM and no network: the playbook plans and the live probe is stubbed, so results are repeatable.
"""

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
    """Every test runs without an LLM (no keys) and without calling the demo app."""
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("MICROSOC_GCP_PROJECT", raising=False)

    async def skipped(ip):
        return {"probe": "skipped", "reason": "test"}
    monkeypatch.setattr(verify_mod, "probe_blocked", skipped)


def incident(store, attack=AttackType.SQLI, n=1, conf=0.95):
    """Store n detections from one IP, which become one incident, and return its id."""
    inc_id = None
    for _ in range(n):
        ev = Event(datetime.now(timezone.utc), IP, "GET", "/p", "id=1' or 1=1--", status=200)
        inc_id, _ = store.record_detection(Detection(ev, attack, "hybrid", conf, ["SQLI-001"], ["SQLI-001: Tautology"]))
    return inc_id


def test_risk_and_severity():
    """The risk formula gives sensible severities for a strong and a weak case."""
    assert severity_for(risk_score("sqli", 0.95, 5)) in ("high", "critical")
    assert severity_for(risk_score("abnormal", 0.5, 1)) == "medium"


def test_validate_plan_drops_foreign_ip_and_forces_alert():
    """An LLM plan cannot target another IP, cannot block for too long and always gets an alert."""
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
    """A weak incident only raises an alert, and that runs without asking a human."""
    store = Store(":memory:")
    inc_id = incident(store, AttackType.XSS, n=1, conf=0.6)
    agent = ResponseAgent(store, InMemorySaver())
    result = asyncio.run(agent.run(inc_id))
    assert "__interrupt__" not in result
    acts = store.actions(inc_id)
    assert [a["tool"] for a in acts] == ["send_alert"] and acts[0]["status"] == "verified"
    assert store.incident(inc_id)["status"] == "open"


def test_block_pauses_for_approval_then_executes_and_verifies():
    """block_ip waits for a human; after approval it runs, is verified and is in the audit trail."""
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


def test_agents_leave_notes_in_order():
    """Each agent writes its note in the right order, and a report is saved."""
    store = Store(":memory:")
    inc_id = incident(store, AttackType.XSS, n=1, conf=0.9)
    asyncio.run(ResponseAgent(store, InMemorySaver()).run(inc_id))
    actors = [e["actor"] for e in store.audit_trail(inc_id) if (e.get("details") or {}).get("note")]
    assert actors == ["investigator", "risk_assessor", "planner", "reporter"]
    assert store.incident(inc_id)["report"].startswith("# Incident #")


def test_uncertain_incident_needs_approval_even_for_rate_limit():
    """A case only the model saw, with low confidence, needs approval even for a rate limit."""
    store = Store(":memory:")
    ev = Event(datetime.now(timezone.utc), IP, "POST", "/login", body="u=a&p=b", status=401)
    inc_id, _ = store.record_detection(Detection(ev, AttackType.BRUTE_FORCE, "lstm", 0.65, ["SEQ-LSTM"], ["session"]))
    result = asyncio.run(ResponseAgent(store, InMemorySaver()).run(inc_id))
    assert "__interrupt__" in result
    [pending] = store.actions(inc_id, status="awaiting_approval")
    assert pending["tool"] == "rate_limit"
    assert "routed_to_human" in [e["event"] for e in store.audit_trail(inc_id)]


def test_unverified_block_is_retried_then_falls_back_to_rate_limit(monkeypatch):
    """If the block cannot be confirmed it is retried, then replaced by a strict rate limit."""
    async def failing_probe(ip):
        return {"probe": "sent", "status_code": 200, "passed": False}
    monkeypatch.setattr(verify_mod, "probe_blocked", failing_probe)
    store = Store(":memory:")
    inc_id = incident(store, n=4)
    agent = ResponseAgent(store, InMemorySaver())

    async def flow():
        await agent.run(inc_id)
        [pending] = store.actions(inc_id, status="awaiting_approval")
        agent.decide(pending["id"], approve=True, analyst="tester")
        return await agent.resume(inc_id)

    final = asyncio.run(flow())
    events = [e["event"] for e in store.audit_trail(inc_id)]
    assert "retrying_action" in events and "fallback_action" in events
    fallback = next(a for a in store.actions(inc_id) if a["tool"] == "rate_limit")
    assert fallback["status"] == "verified" and fallback["args"]["requests_per_minute"] == 1
    assert final["outcome"] == "contained"


def test_recover_resumes_run_decided_while_down():
    """Approved while the backend was down: a fresh agent finds the paused run and finishes it."""
    store = Store(":memory:")
    inc_id = incident(store, n=4)
    saver = InMemorySaver()
    asyncio.run(ResponseAgent(store, saver).run(inc_id))
    [pending] = store.actions(inc_id, status="awaiting_approval")
    store.update_action(pending["id"], status="approved", decided_by="tester")  # decided while backend was down
    fresh = ResponseAgent(store, saver)  # new process: no in-memory thread map
    assert asyncio.run(fresh.recover()) == [inc_id]
    assert store.incident(inc_id)["status"] == "mitigated" and store.is_blocked(IP)


def test_false_positive_rollback_unblocks():
    """Marking a false positive lifts the block again."""
    store = Store(":memory:")
    inc_id = incident(store, n=4)
    agent = ResponseAgent(store, InMemorySaver())

    async def flow():
        await agent.run(inc_id)
        [pending] = store.actions(inc_id, status="awaiting_approval")
        agent.decide(pending["id"], approve=True, analyst="tester")
        await agent.resume(inc_id)
        return await agent.rollback(inc_id, "tester", "it was a pentest")

    undone = asyncio.run(flow())
    assert [u["tool"] for u in undone] == ["unblock_ip"]
    assert not store.is_blocked(IP) and store.incident(inc_id)["status"] == "false_positive"


def test_rejected_block_is_not_executed():
    """A rejected block never reaches the firewall."""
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
