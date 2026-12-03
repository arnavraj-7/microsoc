"""Correlation, adaptive learning, copilot and tool resilience."""

import asyncio
from datetime import datetime, timezone

from microsoc.adaptive import AdaptiveLearner
from microsoc.agent.risk import assess
from microsoc.agent.tools import ToolClient
from microsoc.copilot import Copilot
from microsoc.correlation import Correlator
from microsoc.detection.types import AttackType, Detection
from microsoc.events import Event
from microsoc.store import Store


def record(store, ip, attack=AttackType.SQLI, path="/login", rules=("SQLI-001",), conf=0.9, payload="x' or 1=1"):
    """Store one detection and return the id of its incident."""
    ev = Event(datetime.now(timezone.utc), ip, "GET", path, query=f"q={payload}", status=200)
    return store.record_detection(Detection(ev, attack, "rule", conf, list(rules), ["e"]))[0]


def test_distributed_multivector_and_subnet_campaigns():
    """All three campaign patterns are found, with the right target, subnet and IP."""
    store = Store(":memory:")
    ids = [record(store, f"203.0.113.{i}") for i in (10, 11, 12)]  # 3 IPs, same /24, same endpoint
    record(store, "198.51.100.5", AttackType.XSS, path="/search")
    record(store, "198.51.100.5", AttackType.SQLI, path="/products")  # one IP, two attack types
    camps = {c["kind"]: c for c in Correlator(store).analyze()["campaigns"]}
    assert set(camps) == {"distributed", "subnet", "multi_vector"}
    assert camps["distributed"]["key"] == "/login" and set(camps["distributed"]["incident_ids"]) == set(ids)
    assert camps["subnet"]["key"] == "203.0.113.0/24"
    assert camps["multi_vector"]["ips"] == ["198.51.100.5"]


def test_campaign_raises_risk():
    """The same incident scores higher as part of a campaign, and the breakdown says why."""
    store = Store(":memory:")
    ids = [record(store, f"203.0.113.{i}") for i in (10, 11, 12)]
    inc = store.incident(ids[0])
    plain = assess(inc)["score"]
    boosted = assess(inc, campaigns=Correlator(store).campaigns_for(ids[0]))
    assert boosted["score"] > plain and any("campaign" in p["factor"] for p in boosted["breakdown"])


def test_false_positive_feedback_downweights_rule(tmp_path):
    """A false positive lowers the rule's weight, adds a training sample and, twice, sends the IP to review."""
    store = Store(tmp_path / "soc.db")
    learner = AdaptiveLearner(store)
    inc = record(store, "192.0.2.1", rules=("XSS-005",), attack=AttackType.XSS, payload="alert(1)")
    # Weight after one false positive: (0 + 4) / (0 + 1 + 4) = 0.8.
    out = learner.record(inc, "false_positive", "tester", "marketing page with alert() in copy")
    assert out["rules"]["XSS-005"] == 0.8 and out["training_samples_added"] == 1
    assert (tmp_path / "feedback" / "payloads.jsonl").read_text().count('"label": "normal"') == 1

    ev = Event(datetime.now(timezone.utc), "192.0.2.1", "GET", "/", query="q=alert(1)")
    det = Detection(ev, AttackType.XSS, "rule", 0.7, ["XSS-005"], [])
    # Live confidence is scaled: 0.7 * 0.8 = 0.56.
    learner.adjust([det])
    assert abs(det.confidence - 0.56) < 1e-9 and "Adaptive" in det.evidence[-1]

    store.update_incident(inc, status="false_positive")  # what the API's rollback does
    second = record(store, "192.0.2.1", rules=("XSS-005",), attack=AttackType.XSS)
    assert second != inc
    learner.record(second, "false_positive", "tester")
    assert learner.needs_review("192.0.2.1")


def test_true_positive_keeps_weight_high(tmp_path):
    """A confirmed attack keeps its rule at full weight."""
    store = Store(tmp_path / "soc.db")
    learner = AdaptiveLearner(store)
    inc = record(store, "192.0.2.2")
    assert learner.record(inc, "true_positive", "tester")["rules"]["SQLI-001"] == 1.0


def test_copilot_offline_answers():
    """Without an LLM the copilot still answers from stored data."""
    store = Store(":memory:")
    record(store, "203.0.113.9", AttackType.BRUTE_FORCE, rules=("BF-001",))
    record(store, "203.0.113.9", AttackType.BRUTE_FORCE, rules=("BF-001",))
    record(store, "198.51.100.1")
    bot = Copilot(store, Correlator(store), AdaptiveLearner(store))
    ask = lambda q: asyncio.run(bot.ask(q))  # noqa: E731

    r = ask("show brute-force attempts in the last hour")
    assert r["mode"] == "offline" and "1 brute force incidents in the last hour" in r["answer"]
    assert "203.0.113.9" in ask("which IPs attacked us the most?")["answer"]
    assert "Nothing is waiting" in ask("anything pending my approval?")["answer"]
    assert ask("tell me about incident 1")["answer"].startswith("Incident #1")


def test_tool_client_retries_then_opens_circuit():
    """A broken tool is retried, and after three failed calls it is skipped (circuit open)."""
    store = Store(":memory:")
    client = ToolClient(store)
    calls = {"n": 0}

    async def flaky(name, args):
        calls["n"] += 1
        raise ConnectionError("transport down")
    client._once = flaky

    async def flow():
        results = [await client.call("check_ip_status", {"ip": "192.0.2.1"}, retries=1) for _ in range(4)]
        return results
    results = asyncio.run(flow())
    assert calls["n"] == 6  # 3 calls x 2 attempts, then the breaker opens
    assert results[0]["ok"] is False and results[0]["attempts"] == 2
    assert results[3].get("circuit_open") is True


def test_hidden_passwords_are_not_stored_or_used_for_retraining(tmp_path):
    """A hidden password is neither stored nor used as a training sample."""
    store = Store(str(tmp_path / "soc.db"))
    ev = Event(datetime.now(timezone.utc), "203.0.113.9", "POST", "/login", body="username=a&password=hunter22", status=401)
    inc = store.record_detection(Detection(ev, AttackType.SQLI, "rule", 0.9, ["SQLI-001"], ["e"]))[0]
    assert store.detections(inc)[0]["payload"] == "/login username=a&password=********"
    learner = AdaptiveLearner(store)
    assert learner.record(inc, "false_positive", "arnav")["training_samples_added"] == 0


def test_copilot_gives_the_model_the_chat_so_far(monkeypatch):
    """Earlier messages of the chat go to the model before the new question, in order."""
    from langchain_core.messages import AIMessage

    from microsoc import copilot as copilot_mod

    seen = []

    class FakeModel:
        def bind_tools(self, tools):
            return self

        async def ainvoke(self, messages):
            seen.extend(messages)
            return AIMessage("ok")

    monkeypatch.setattr(copilot_mod.llm_providers, "model_names", lambda: [("fake", "fake-model")])
    monkeypatch.setattr(copilot_mod.llm_providers, "make_model", lambda provider, model: FakeModel())
    store = Store(":memory:")
    bot = Copilot(store, Correlator(store), AdaptiveLearner(store))
    history = [{"role": "user", "text": "who attacked most?"}, {"role": "assistant", "text": "203.0.113.9"}]
    r = asyncio.run(bot.ask("and what did it do?", history))

    assert r["answer"] == "ok"
    assert [type(m).__name__ for m in seen] == ["SystemMessage", "HumanMessage", "AIMessage", "HumanMessage"]
    assert [m.content for m in seen[1:]] == ["who attacked most?", "203.0.113.9", "and what did it do?"]
