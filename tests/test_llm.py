"""LLM provider order and fallback."""

import asyncio

import pytest

from microsoc import llm
from microsoc.agent import planner
from microsoc.copilot import _text

INCIDENT = {"id": 1, "src_ip": "203.0.113.7", "attack_type": "sqli", "severity": "high", "risk_score": 80,
            "detection_count": 4, "max_confidence": 0.95}


@pytest.fixture(autouse=True)
def clean(monkeypatch):
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("MICROSOC_GCP_PROJECT", raising=False)
    planner._plan_cache.clear()
    yield
    planner._plan_cache.clear()


def test_gemini_is_tried_before_groq(monkeypatch):
    assert llm.model_names() == [] and "playbook only" in llm.describe()
    monkeypatch.setenv("GROQ_API_KEY", "x")
    assert {p for p, _ in llm.model_names()} == {"groq"}
    monkeypatch.setenv("MICROSOC_GCP_PROJECT", "p")
    assert [p for p, _ in llm.model_names()] == ["gemini", "gemini", "groq", "groq"]


class FakeModel:
    def __init__(self, name):
        self.name = name

    def with_structured_output(self, schema):
        return self

    async def ainvoke(self, messages):
        if self.name == llm.GEMINI_MODEL:
            raise RuntimeError("quota")
        return planner.ResponsePlan(summary="s", reasoning="r", actions=[
            {"tool": "block_ip", "args": {"ip": "8.8.8.8"}, "why": "not the attacker"},
            {"tool": "block_ip", "args": {"ip": INCIDENT["src_ip"], "duration_minutes": 60}, "why": "attacker"}])


def test_planner_falls_back_and_still_validates(monkeypatch):
    monkeypatch.setenv("MICROSOC_GCP_PROJECT", "p")
    monkeypatch.setattr(llm, "make_model", lambda provider, name: FakeModel(name))
    plan, who = asyncio.run(planner.make_plan(INCIDENT, []))
    assert who == f"llm:{llm.GEMINI_FALLBACK}"
    assert [a.tool for a in plan.actions] == ["send_alert", "block_ip"]
    assert plan.actions[1].args["ip"] == INCIDENT["src_ip"]


def test_playbook_when_no_model_can_be_built(monkeypatch):
    monkeypatch.setenv("MICROSOC_GCP_PROJECT", "p")

    def broken(provider, name):
        raise RuntimeError("no credentials")
    monkeypatch.setattr(llm, "make_model", broken)
    assert asyncio.run(planner.make_plan(INCIDENT, []))[1] == "playbook"


def test_text_handles_gemini_blocks():
    assert _text("a") == "a" and _text([{"type": "text", "text": "a"}, "b"]) == "ab"
