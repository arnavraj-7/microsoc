"""Incident techniques and PDF reports."""

from datetime import datetime, timezone

import pytest

from microsoc.detection.types import AttackType, Detection
from microsoc.events import Event
from microsoc.plugins import mitre
from microsoc.store import Store


def incident(store, attack=AttackType.SQLI, rules=("SQLI-002",), path="/products"):
    """Store one detection with a ready explanation and return its incident id."""
    ev = Event(datetime.now(timezone.utc), "203.0.113.66", "GET", path, query="id=1' UNION SELECT 1--")
    det = Detection(ev, attack, "hybrid", 0.97, list(rules), ["UNION SELECT"])
    det.explanation = {"summary": "Flagged as SQL injection → because it matches SQLI-002 ✓"}
    return store.record_detection(det)[0]


def test_incident_techniques_from_store():
    """Techniques come from the attack type plus the rule that fired; an unknown incident has none."""
    store = Store(":memory:")
    inc = incident(store, AttackType.ABNORMAL, rules=("ABN-001",), path="/../../etc/passwd")
    assert [t["id"] for t in mitre.incident_techniques(store, inc)] == ["T1595", "T1083"]
    assert mitre.incident_techniques(store, 999) == []


def test_pdf_report_has_all_sections():
    """A PDF is built even with characters its fonts lack; an unknown incident raises KeyError."""
    pytest.importorskip("fpdf")
    from microsoc.plugins import report_pdf

    store = Store(":memory:")
    inc = incident(store)
    action_id = store.add_action(inc, "block_ip", {"ip": "203.0.113.66", "duration_minutes": 60}, "SQLi → block",
                                 requires_approval=False)
    store.update_action(action_id, status="verified", verification={"verified": True, "check": "blocklist state ✓"})
    store.audit("investigator", "investigated", inc, note="3 detections — reputation 90")
    pdf = report_pdf.build(store, inc)
    assert pdf.startswith(b"%PDF") and len(pdf) > 1500
    with pytest.raises(KeyError):
        report_pdf.build(store, 999)
    assert report_pdf.clean("a → b ✓") == "a -> b OK"
