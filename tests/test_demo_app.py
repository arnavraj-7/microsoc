"""The demo shop: access log and simulated firewall (demo_app/app.py)."""

import json

import pytest


@pytest.fixture
def client(tmp_path, monkeypatch):
    """The shop on temporary files. Modules are reloaded because they read the environment at import."""
    monkeypatch.setenv("MICROSOC_ACCESS_LOG", str(tmp_path / "access.log"))
    monkeypatch.setenv("MICROSOC_DB", str(tmp_path / "soc.db"))
    import importlib

    import microsoc.store
    importlib.reload(microsoc.store)
    from demo_app import app as demo
    importlib.reload(demo)
    demo.app.testing = True
    return demo, demo.app.test_client(), tmp_path / "access.log"


def test_logs_requests_with_forwarded_ip_and_body(client):
    """A request is logged with the forwarded IP, the status and the form body."""
    demo, c, log = client
    c.post("/login", data={"username": "admin", "password": "nope"}, headers={"X-Forwarded-For": "203.0.113.9"})
    entry = json.loads(log.read_text().splitlines()[-1])
    assert entry["src_ip"] == "203.0.113.9" and entry["status"] == 401
    assert "username=admin" in entry["body"]


def test_enforces_block_and_rate_limit(client):
    """A blocked IP gets 403; a limited IP gets 429 after its allowance."""
    demo, c, _ = client
    demo.store.block_ip("203.0.113.66", "test", 10)
    assert c.get("/", headers={"X-Forwarded-For": "203.0.113.66"}).status_code == 403
    demo.store.set_rate_limit("198.51.100.5", 2)
    codes = [c.get("/", headers={"X-Forwarded-For": "198.51.100.5"}).status_code for _ in range(4)]
    assert codes[:2] == [200, 200] and 429 in codes


def test_probe_requests_are_not_logged(client):
    """The verifier's own check must not show up as visitor traffic."""
    _, c, log = client
    c.get("/", headers={"X-MicroSOC-Probe": "1"})
    assert not log.exists() or log.read_text() == ""
