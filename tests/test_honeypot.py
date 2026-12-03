"""Honeypot trap pages, rule and attacker profiles."""

from datetime import datetime, timezone

from flask import Flask

from demo_app.plugins import honeypot as trap_pages
from microsoc.detection.rules import RuleEngine
from microsoc.detection.types import AttackType
from microsoc.events import Event
from microsoc.plugins import honeypot


def event(path, body=""):
    """A request to a path; with a body it is a POST."""
    return Event(datetime.now(timezone.utc), "192.0.2.9", "POST" if body else "GET", path, body=body)


def test_trap_pages_look_real():
    """Every trap page answers like a real one, fake login error and fake secrets included."""
    app = Flask(__name__)
    app.register_blueprint(trap_pages.bp)
    client = app.test_client()
    for path in trap_pages.TRAP_PATHS:
        assert client.get(path).status_code == 200, path
    assert b"Invalid username" in client.post("/wp-login.php", data={"log": "admin", "pwd": "x"}).data
    assert b"DB_PASSWORD" in client.get("/.env").data


def test_honeypot_rule_flags_traps_only():
    """The rule is added once and matches trap paths only, not similar real paths."""
    rules = RuleEngine()
    honeypot.install(rules)
    honeypot.install(rules)  # installing twice must not duplicate the rule
    assert sum(s.rule_id == "HP-001" for s in rules.signatures) == 1
    for path in ["/admin", "/.env", "/wp-login.php", "/phpmyadmin/index.php"]:
        hits = rules.match_signatures(event(path))
        assert [s.rule_id for s in hits] == ["HP-001"] and hits[0].attack_type == AttackType.ABNORMAL, path
    for path in ["/", "/administrator-guide", "/admin3.php", "/products"]:
        assert not rules.match_signatures(event(path)), path


def test_honeypot_profiles_group_by_ip():
    """Hits are grouped into one profile per IP with paths and usernames; other attacks are ignored."""
    rows = [
        {"src_ip": "192.0.2.9", "ts": "2026-01-01T10:00:00", "path": "/admin", "payload": "/admin",
         "rule_ids": ["HP-001"], "incident_id": 3},
        {"src_ip": "192.0.2.9", "ts": "2026-01-01T10:01:00", "path": "/wp-login.php",
         "payload": "/wp-login.php log=root&pwd=toor", "rule_ids": ["HP-001"], "incident_id": 3},
        {"src_ip": "198.51.100.1", "ts": "2026-01-01T10:02:00", "path": "/products", "payload": "/products?id=1'",
         "rule_ids": ["SQLI-001"], "incident_id": 4},
    ]
    [p] = honeypot.profiles(rows)
    assert p["ip"] == "192.0.2.9" and p["hits"] == 2 and p["paths"] == ["/admin", "/wp-login.php"]
    assert p["usernames"] == ["root"] and p["last_seen"] == "2026-01-01T10:01:00"
