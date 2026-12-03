"""The whole backend through its HTTP API: ingest, detect, approve, block (microsoc/api)."""

import json
import time
from datetime import datetime, timezone

import pytest
from fastapi.testclient import TestClient

from microsoc.agent import verify as verify_mod


@pytest.fixture
def client(tmp_path, monkeypatch):
    """The real app on temporary files. Modules are reloaded because they read the environment at import."""
    monkeypatch.delenv("GROQ_API_KEY", raising=False)
    monkeypatch.delenv("MICROSOC_GCP_PROJECT", raising=False)
    monkeypatch.setenv("MICROSOC_DB", str(tmp_path / "soc.db"))
    monkeypatch.setenv("MICROSOC_CHECKPOINT_DB", str(tmp_path / "ckpt.db"))
    monkeypatch.setenv("MICROSOC_ACCESS_LOG", str(tmp_path / "access.log"))

    async def skipped(ip):
        return {"probe": "skipped", "reason": "test"}
    monkeypatch.setattr(verify_mod, "probe_blocked", skipped)

    import importlib

    import microsoc.api.app as api
    import microsoc.store
    importlib.reload(microsoc.store)
    importlib.reload(api)
    with TestClient(api.app) as c:
        yield c


def line(query, ip="203.0.113.7", path="/products", status=200, method="GET", body=""):
    """One JSON access-log line, as the demo app writes it."""
    return json.dumps({"timestamp": datetime.now(timezone.utc).isoformat(), "src_ip": ip, "method": method,
                       "path": path, "query": query, "body": body, "status": status})


def wait_for(fn, timeout=5.0):
    """Poll until fn() returns something: the agents run in the background."""
    end = time.time() + timeout
    while time.time() < end:
        value = fn()
        if value:
            return value
        time.sleep(0.05)
    raise AssertionError("condition not met in time")


def test_ingest_detect_approve_block_flow(client):
    """Full story: attack lines in, approval requested, approved, IP blocked, report available."""
    attacks = [line("id=1' UNION SELECT username,password FROM users--") for _ in range(4)]
    assert client.post("/api/ingest", json={"lines": [line("id=2")] + attacks}).json() == {"ingested": 5}

    stats = client.get("/api/stats").json()
    assert stats["events_total"] == 5 and stats["detections"] >= 4

    pending = wait_for(lambda: client.get("/api/actions", params={"status": "awaiting_approval"}).json())
    assert pending[0]["tool"] == "block_ip"
    inc_id = pending[0]["incident_id"]

    r = client.post(f"/api/actions/{pending[0]['id']}/decision", json={"approve": True, "analyst": "tester"})
    assert r.status_code == 200
    wait_for(lambda: client.get(f"/api/incidents/{inc_id}").json()["incident"]["status"] == "mitigated")

    detail = client.get(f"/api/incidents/{inc_id}").json()
    assert any(e["event"] == "action_verified" for e in detail["timeline"])
    assert client.get("/api/firewall").json()["blocked"][0]["ip"] == "203.0.113.7"
    report = client.post(f"/api/incidents/{inc_id}/report").json()["report"]
    assert "Incident #" in report

    # second decision on the same action is rejected
    assert client.post(f"/api/actions/{pending[0]['id']}/decision",
                       json={"approve": True, "analyst": "tester"}).status_code == 409


def test_blocked_traffic_does_not_open_new_incidents(client):
    """Traffic the firewall already refused is counted as blocked and opens no new incident."""
    client.post("/api/ingest", json={"lines": [line("id=1' or '1'='1")]})
    store = client.app.state.store
    store.block_ip("203.0.113.7", "test", 10)
    before = store.stats()["incidents"]
    client.post("/api/ingest", json={"lines": [line("id=1' or '1'='1", status=403)]})
    assert store.stats()["incidents"] == before
    assert client.get("/api/stats").json()["blocked_requests"] == 1
