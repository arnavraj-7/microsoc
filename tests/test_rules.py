from datetime import datetime, timedelta, timezone

import pytest

from microsoc.detection.rules import RuleEngine
from microsoc.detection.types import AttackType
from microsoc.events import Event

T0 = datetime(2026, 11, 27, 10, 0, 0, tzinfo=timezone.utc)


def ev(path="/", query="", body="", status=200, ip="203.0.113.7", t=T0, method="GET"):
    return Event(timestamp=t, src_ip=ip, method=method, path=path, query=query, body=body, status=status)


@pytest.mark.parametrize("query", [
    "id=1' OR '1'='1",
    "id=1 UNION SELECT username,password FROM users",
    "id=1; DROP TABLE users",
    "id=1' AND sleep(5)--",
    "q=x' --",
])
def test_detects_sqli(query):
    types = {d.attack_type for d in RuleEngine().inspect(ev("/products", query))}
    assert AttackType.SQLI in types


@pytest.mark.parametrize("query", [
    "q=<script>alert(1)</script>",
    "q=<img src=x onerror=alert(1)>",
    "next=javascript:alert(document.cookie)",
    "q=<svg/onload=alert(1)>",
])
def test_detects_xss(query):
    types = {d.attack_type for d in RuleEngine().inspect(ev("/search", query))}
    assert AttackType.XSS in types


def test_detects_path_traversal():
    dets = RuleEngine().inspect(ev("/download", "file=../../../../etc/passwd"))
    assert any(d.attack_type is AttackType.ABNORMAL for d in dets)


@pytest.mark.parametrize("query", [
    "q=laptop&sort=price",
    "name=O'Brien",
    "page=2&category=shoes",
])
def test_benign_requests_are_clean(query):
    assert RuleEngine().inspect(ev("/search", query)) == []


def test_multiple_signatures_raise_confidence():
    engine = RuleEngine()
    single = engine.inspect(ev("/p", "id=1 UNION SELECT 1"))[0].confidence
    multi = engine.inspect(ev("/p", "id=1' UNION SELECT table_name FROM information_schema.tables--"))[0].confidence
    assert multi > single


def test_brute_force_after_threshold_and_cooldown():
    engine = RuleEngine()
    found = []
    for i in range(25):
        found += engine.inspect(ev("/login", status=401, method="POST", t=T0 + timedelta(seconds=i)))
    bf = [d for d in found if d.attack_type is AttackType.BRUTE_FORCE]
    assert len(bf) == 1  # fires once, then cooldown suppresses repeats
    assert "BF-001" in bf[0].rule_ids


def test_failed_logins_spread_over_time_are_not_brute_force():
    engine = RuleEngine()
    found = []
    for i in range(12):
        found += engine.inspect(ev("/login", status=401, t=T0 + timedelta(minutes=2 * i)))
    assert not any(d.attack_type is AttackType.BRUTE_FORCE for d in found)


def test_scan_detection():
    engine = RuleEngine()
    found = []
    for i in range(20):
        found += engine.inspect(ev(f"/admin{i}.php", status=404, t=T0 + timedelta(seconds=i)))
    assert any("ABN-SCAN" in d.rule_ids for d in found)
