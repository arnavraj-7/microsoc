from datetime import datetime, timezone
from pathlib import Path

import pytest

from microsoc.detection.hybrid import HybridDetector
from microsoc.detection.rules import RuleEngine
from microsoc.detection.types import AttackType
from microsoc.events import Event

MODEL = Path("models/payload_lstm.pt")
needs_model = pytest.mark.skipif(not MODEL.exists(), reason="train the LSTM first")


def ev(query, path="/products"):
    return Event(timestamp=datetime(2026, 11, 27, tzinfo=timezone.utc), src_ip="203.0.113.7",
                 method="GET", path=path, query=query, status=200)


def test_rules_only_mode_without_weights(tmp_path):
    det = HybridDetector(model_path=tmp_path / "missing.pt")
    assert det.mode == "rules-only"
    hits = det.inspect(ev("id=1 UNION SELECT 1,2"))
    assert hits and hits[0].attack_type is AttackType.SQLI


@needs_model
def test_rule_and_model_agree_is_hybrid():
    hits = HybridDetector().inspect(ev("id=1' UNION SELECT username,password FROM users--"))
    sqli = [d for d in hits if d.attack_type is AttackType.SQLI]
    assert sqli and sqli[0].source == "hybrid" and sqli[0].confidence > 0.95
    assert any(e.startswith("LSTM:") for e in sqli[0].evidence)


@needs_model
@pytest.mark.parametrize("query,attack", [
    ("id=1'||'x'='x", AttackType.SQLI),              # concatenation tautology, no OR keyword
    ("id=5 UnIoN/**/SeLeCt 1,2", AttackType.SQLI),   # comment instead of whitespace
    ("q=<dEtAiLs open oNtOgGlE=prompt(1)>", AttackType.XSS),  # rare event handler
])
def test_model_catches_obfuscation_missed_by_rules(query, attack):
    assert RuleEngine().inspect(ev(query)) == []
    hits = HybridDetector().inspect(ev(query))
    assert any(d.attack_type is attack and d.source == "lstm" for d in hits)


@needs_model
@pytest.mark.parametrize("query", ["q=red+shoes&sort=price", "user=o'brien&page=2", "id=4521"])
def test_benign_stays_clean(query):
    assert HybridDetector().inspect(ev(query)) == []
