"""The SQLite store: incident grouping, actions, audit trail, firewall, totals (microsoc/store.py)."""

from datetime import datetime, timezone

import pytest

from microsoc.detection.types import AttackType, Detection
from microsoc.events import Event
from microsoc.store import Store


@pytest.fixture
def store():
    """A fresh in-memory database for each test."""
    return Store(":memory:")


def det(ip="203.0.113.7", attack=AttackType.SQLI, conf=0.9):
    """One detection with adjustable IP, type and confidence."""
    ev = Event(datetime.now(timezone.utc), ip, "GET", "/p", "id=1' or 1=1--", status=200)
    return Detection(ev, attack, "rule", conf, ["SQLI-001"], ["SQLI-001: Tautology"])


def test_detections_group_into_one_incident(store):
    """Repeats from one IP and type join one incident, which keeps the highest confidence."""
    first, new1 = store.record_detection(det(conf=0.7))
    second, new2 = store.record_detection(det(conf=0.95))
    assert first == second and new1 and not new2
    inc = store.incident(first)
    assert inc["detection_count"] == 2 and inc["max_confidence"] == 0.95
    assert store.detections(first)[0]["rule_ids"] == ["SQLI-001"]


def test_different_ip_or_type_opens_new_incident(store):
    """Another IP or another attack type gets its own incident."""
    a, _ = store.record_detection(det())
    b, _ = store.record_detection(det(ip="198.51.100.1"))
    c, _ = store.record_detection(det(attack=AttackType.XSS))
    assert len({a, b, c}) == 3


def test_closed_incident_is_not_reused(store):
    """A new attack after an incident was closed opens a new one."""
    a, _ = store.record_detection(det())
    store.update_incident(a, status="mitigated")
    b, new = store.record_detection(det())
    assert new and b != a


def test_actions_and_audit_trail(store):
    """Action status, result and the audit trail survive the round trip through the database."""
    inc, _ = store.record_detection(det())
    aid = store.add_action(inc, "block_ip", {"ip": "203.0.113.7"}, "repeated SQLi", requires_approval=True)
    assert store.action(aid)["status"] == "awaiting_approval"
    store.update_action(aid, status="executed", result={"ok": True})
    assert store.action(aid)["result"] == {"ok": True}
    store.audit("analyst", "action_approved", inc, aid, note="looks right")
    events = [e["event"] for e in store.audit_trail(inc)]
    assert events == ["incident_opened", "action_approved"]


def test_firewall_block_and_expiry(store):
    """A block ends when its time is over; rate limits are stored."""
    store.block_ip("1.2.3.4", "test", minutes=30)
    assert store.is_blocked("1.2.3.4")
    store._exec("UPDATE blocked_ips SET expires_at='2000-01-01T00:00:00+00:00'")
    assert not store.is_blocked("1.2.3.4")
    store.set_rate_limit("5.6.7.8", 10)
    assert store.rate_limit_for("5.6.7.8") == 10


def test_stats(store):
    """The totals match what was stored."""
    store.record_detection(det())
    s = store.stats()
    assert s["detections"] == 1 and s["open_incidents"] == 1 and s["by_attack_type"] == {"sqli": 1}
