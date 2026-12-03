"""The hybrid detector: rules, payload BiLSTM, session LSTM and their explanations (microsoc/detection).

Tests that need trained weights are skipped if the files in models/ are missing.
"""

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
    """A GET request with this query string."""
    return Event(timestamp=datetime(2026, 11, 27, tzinfo=timezone.utc), src_ip="203.0.113.7",
                 method="GET", path=path, query=query, status=200)


def test_rules_only_mode_without_weights(tmp_path):
    """Without weights the detector still works, with the rules alone."""
    det = HybridDetector(model_path=tmp_path / "missing.pt", session_path=None)
    assert det.mode == "rules-only"
    hits = det.inspect(ev("id=1 UNION SELECT 1,2"))
    assert hits and hits[0].attack_type is AttackType.SQLI


@needs_model
def test_rule_and_model_agree_is_hybrid():
    """Rule and model agree: a hybrid detection with very high confidence."""
    hits = HybridDetector().inspect(ev("id=1' UNION SELECT username,password FROM users--"))
    sqli = [d for d in hits if d.attack_type is AttackType.SQLI]
    assert sqli and sqli[0].source == "hybrid" and sqli[0].confidence > 0.95
    assert any(e.startswith("LSTM:") for e in sqli[0].evidence)


@needs_model
@pytest.mark.parametrize("query,attack", [
    ("id=1'||'x'='x", AttackType.SQLI),              # concatenation tautology
    ("id=5 UnIoN/**/SeLeCt 1,2", None),              # comment instead of whitespace: attack, type unsure
    ("q=<dEtAiLs open oNtOgGlE=prompt(1)>", AttackType.XSS),  # rare event handler
])
def test_model_catches_obfuscation_missed_by_rules(query, attack):
    """Obfuscated payloads that no rule matches are caught by the model alone."""
    assert RuleEngine().inspect(ev(query)) == []
    hits = HybridDetector().inspect(ev(query))
    assert any(d.source == "lstm" and (attack is None or d.attack_type is attack) for d in hits)


@needs_model
@pytest.mark.parametrize("query", ["q=red+shoes&sort=price", "user=o'brien&page=2", "id=4521"])
def test_benign_stays_clean(query):
    """Ordinary requests, an apostrophe in a name included, raise nothing."""
    assert HybridDetector().inspect(ev(query)) == []


def test_every_detection_is_explained(tmp_path):
    """The explanation highlights the exact matched text and names the rule."""
    det = HybridDetector(model_path=tmp_path / "missing.pt", session_path=None)
    [hit] = det.inspect(ev("id=1 UNION SELECT name FROM users"))
    ex = hit.explanation
    span = next(h for h in ex["highlights"] if h["source"] == "rule")
    assert ex["payload"][span["start"]:span["end"]].lower() == "union select"
    assert "SQLI-002" in ex["summary"] and ex["factors"][0]["weight"] == 0.95


@needs_model
def test_explanation_includes_model_attention():
    """A model-only hit is explained by the characters the model paid attention to."""
    hits = HybridDetector().inspect(ev("id=1'||'x'='x"))
    ex = hits[0].explanation
    assert ex["model"]["label"] == "sqli"
    assert any(h["source"] == "model" for h in ex["highlights"])
    assert "no signature matched" in ex["summary"]


SESSION = Path("models/session_lstm.pt")


@pytest.mark.skipif(not SESSION.exists(), reason="train the session LSTM first")
def test_session_model_catches_low_and_slow_brute_force(tmp_path):
    """Guesses too slow for the rule are recognised by the session model."""
    from datetime import timedelta

    start = datetime(2026, 11, 27, tzinfo=timezone.utc)
    login = [Event(start + timedelta(seconds=7 * i), "198.51.100.9", "POST", "/login", body="username=admin&password=x",
                   status=401) for i in range(12)]
    rules = RuleEngine()
    assert not any(rules.inspect(e) for e in login)  # 12 tries spread over 77 s: under the 10/minute rule
    det = HybridDetector(model_path=tmp_path / "missing.pt")
    hits = [d for e in login for d in det.inspect(e)]
    assert hits and hits[0].attack_type is AttackType.BRUTE_FORCE and hits[0].rule_ids == ["SEQ-LSTM"]
    assert "failed logins" in hits[0].explanation["summary"]


@pytest.mark.skipif(not SESSION.exists(), reason="train the session LSTM first")
def test_a_few_mistyped_passwords_are_not_brute_force(tmp_path):
    """A shopper who mistypes a password a few times is not flagged."""
    from datetime import timedelta

    start = datetime(2026, 11, 27, tzinfo=timezone.utc)
    pages = ["/", "/products", "/search", "/", "/products", "/search", "/", "/login"]
    visit = [Event(start + timedelta(seconds=5 * i), "198.51.100.8", "GET", p, status=200) for i, p in enumerate(pages)]
    visit += [Event(start + timedelta(seconds=45 + 6 * i), "198.51.100.8", "POST", "/login",
                    body="username=priya&password=oops", status=401) for i in range(4)]
    det = HybridDetector(model_path=tmp_path / "missing.pt")
    assert not any(det.inspect(e) for e in visit)


@needs_model
def test_passwords_are_hidden_but_still_inspected():
    """Passwords are still inspected for attacks but never appear in what is stored or shown."""
    event = Event(datetime(2026, 11, 27, tzinfo=timezone.utc), "203.0.113.7", "POST", "/login",
                  body="username=admin&password=s3cret%27+OR+%271%27%3D%271", status=401)
    hits = HybridDetector(session_path=None).inspect(event)
    assert any("SQLI-001" in d.rule_ids for d in hits)
    for d in hits:
        assert "s3cret" not in str(d.to_dict()) and "OR '1" not in str(d.to_dict())
        ex = d.explanation
        assert ex["payload"] == event.safe_payload and len(event.safe_payload) == len(event.payload)
        assert "username=admin&password=***" in ex["payload"]
