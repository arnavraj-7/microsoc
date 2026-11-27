"""SQLite persistence: detections, incidents, response actions, audit trail and the
simulated firewall state (blocklist + rate limits) that the demo app enforces."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

from microsoc.detection.types import Detection

DEFAULT_DB = os.environ.get("MICROSOC_DB", "data/microsoc.db")
INCIDENT_WINDOW = timedelta(minutes=10)  # detections of the same IP + type merge into one open incident

SCHEMA = """
CREATE TABLE IF NOT EXISTS detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER REFERENCES incidents(id),
    ts TEXT NOT NULL, src_ip TEXT NOT NULL, method TEXT, path TEXT, payload TEXT, status INTEGER,
    attack_type TEXT NOT NULL, source TEXT NOT NULL, confidence REAL NOT NULL,
    rule_ids TEXT, evidence TEXT
);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    src_ip TEXT NOT NULL, attack_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'low', risk_score INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'open',
    detection_count INTEGER NOT NULL DEFAULT 0, max_confidence REAL NOT NULL DEFAULT 0,
    summary TEXT, reasoning TEXT, agent_thread TEXT
);
CREATE TABLE IF NOT EXISTS actions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER NOT NULL REFERENCES incidents(id),
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    tool TEXT NOT NULL, args TEXT NOT NULL,
    requires_approval INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'proposed',
    reasoning TEXT, result TEXT, verification TEXT, decided_by TEXT
);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL,
    incident_id INTEGER, action_id INTEGER, details TEXT
);
CREATE TABLE IF NOT EXISTS blocked_ips (
    ip TEXT PRIMARY KEY, reason TEXT, created_at TEXT NOT NULL, expires_at TEXT
);
CREATE TABLE IF NOT EXISTS rate_limits (
    ip TEXT PRIMARY KEY, requests_per_minute INTEGER NOT NULL, created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL, severity TEXT NOT NULL, title TEXT NOT NULL, message TEXT, incident_id INTEGER
);
CREATE INDEX IF NOT EXISTS idx_detections_incident ON detections(incident_id);
CREATE INDEX IF NOT EXISTS idx_incidents_lookup ON incidents(src_ip, attack_type, status);
"""

OPEN_STATES = ("open", "awaiting_approval")


def now() -> datetime:
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    return (dt or now()).isoformat()


class Store:
    def __init__(self, path: str | Path = DEFAULT_DB):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.executescript(SCHEMA)
        self._lock = threading.RLock()

    # ------------------------------------------------------------------ helpers
    def _exec(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        with self._lock:
            return self._db.execute(sql, params)

    def _one(self, sql: str, params: tuple = ()) -> dict | None:
        row = self._exec(sql, params).fetchone()
        return _row(row) if row else None

    def _all(self, sql: str, params: tuple = ()) -> list[dict]:
        return [_row(r) for r in self._exec(sql, params).fetchall()]

    # ------------------------------------------------------------------ audit
    def audit(self, actor: str, event: str, incident_id: int | None = None,
              action_id: int | None = None, **details: Any) -> None:
        self._exec(
            "INSERT INTO audit_log (ts, actor, event, incident_id, action_id, details) VALUES (?,?,?,?,?,?)",
            (iso(), actor, event, incident_id, action_id, json.dumps(details, default=str)),
        )

    def audit_trail(self, incident_id: int | None = None, limit: int = 200) -> list[dict]:
        if incident_id is None:
            return self._all("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))
        return self._all("SELECT * FROM audit_log WHERE incident_id=? ORDER BY id", (incident_id,))

    # ------------------------------------------------------------------ detections → incidents
    def record_detection(self, det: Detection) -> tuple[int, bool]:
        """Store a detection and attach it to an open incident. Returns (incident_id, is_new)."""
        ev = det.event
        with self._lock:
            since = iso(now() - INCIDENT_WINDOW)
            inc = self._one(
                "SELECT * FROM incidents WHERE src_ip=? AND attack_type=? AND status IN (?,?) "
                "AND updated_at >= ? ORDER BY id DESC LIMIT 1",
                (ev.src_ip, det.attack_type.value, *OPEN_STATES, since),
            )
            is_new = inc is None
            if is_new:
                cur = self._exec(
                    "INSERT INTO incidents (created_at, updated_at, src_ip, attack_type, detection_count, max_confidence) "
                    "VALUES (?,?,?,?,0,0)",
                    (iso(), iso(), ev.src_ip, det.attack_type.value),
                )
                incident_id = cur.lastrowid
                self.audit("detector", "incident_opened", incident_id,
                           src_ip=ev.src_ip, attack_type=det.attack_type.value)
            else:
                incident_id = inc["id"]
            self._exec(
                "INSERT INTO detections (incident_id, ts, src_ip, method, path, payload, status, attack_type, "
                "source, confidence, rule_ids, evidence) VALUES (?,?,?,?,?,?,?,?,?,?,?,?)",
                (incident_id, ev.timestamp.isoformat(), ev.src_ip, ev.method, ev.path, ev.payload[:2000],
                 ev.status, det.attack_type.value, det.source, det.confidence,
                 json.dumps(det.rule_ids), json.dumps(det.evidence)),
            )
            self._exec(
                "UPDATE incidents SET detection_count = detection_count + 1, "
                "max_confidence = MAX(max_confidence, ?), updated_at = ? WHERE id = ?",
                (det.confidence, iso(), incident_id),
            )
        return incident_id, is_new

    def detections(self, incident_id: int | None = None, limit: int = 100) -> list[dict]:
        if incident_id is None:
            return self._all("SELECT * FROM detections ORDER BY id DESC LIMIT ?", (limit,))
        return self._all("SELECT * FROM detections WHERE incident_id=? ORDER BY id LIMIT ?", (incident_id, limit))

    def incident(self, incident_id: int) -> dict | None:
        return self._one("SELECT * FROM incidents WHERE id=?", (incident_id,))

    def incidents(self, status: str | None = None, limit: int = 100) -> list[dict]:
        if status:
            return self._all("SELECT * FROM incidents WHERE status=? ORDER BY id DESC LIMIT ?", (status, limit))
        return self._all("SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,))

    def update_incident(self, incident_id: int, **fields: Any) -> None:
        if not fields:
            return
        fields["updated_at"] = iso()
        cols = ", ".join(f"{k}=?" for k in fields)
        self._exec(f"UPDATE incidents SET {cols} WHERE id=?", (*fields.values(), incident_id))

    # ------------------------------------------------------------------ actions
    def add_action(self, incident_id: int, tool: str, args: dict, reasoning: str,
                   requires_approval: bool) -> int:
        cur = self._exec(
            "INSERT INTO actions (incident_id, created_at, updated_at, tool, args, requires_approval, status, reasoning) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (incident_id, iso(), iso(), tool, json.dumps(args), int(requires_approval),
             "awaiting_approval" if requires_approval else "approved", reasoning),
        )
        return cur.lastrowid

    def action(self, action_id: int) -> dict | None:
        return self._one("SELECT * FROM actions WHERE id=?", (action_id,))

    def actions(self, incident_id: int | None = None, status: str | None = None, limit: int = 200) -> list[dict]:
        sql, params = "SELECT * FROM actions WHERE 1=1", []
        if incident_id is not None:
            sql += " AND incident_id=?"
            params.append(incident_id)
        if status:
            sql += " AND status=?"
            params.append(status)
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        return self._all(sql, tuple(params))

    def update_action(self, action_id: int, **fields: Any) -> None:
        for key in ("args", "result", "verification"):
            if key in fields and not isinstance(fields[key], str):
                fields[key] = json.dumps(fields[key], default=str)
        fields["updated_at"] = iso()
        cols = ", ".join(f"{k}=?" for k in fields)
        self._exec(f"UPDATE actions SET {cols} WHERE id=?", (*fields.values(), action_id))

    # ------------------------------------------------------------------ simulated firewall
    def block_ip(self, ip: str, reason: str, minutes: int | None) -> None:
        expires = iso(now() + timedelta(minutes=minutes)) if minutes else None
        self._exec("INSERT OR REPLACE INTO blocked_ips (ip, reason, created_at, expires_at) VALUES (?,?,?,?)",
                   (ip, reason, iso(), expires))

    def unblock_ip(self, ip: str) -> bool:
        return self._exec("DELETE FROM blocked_ips WHERE ip=?", (ip,)).rowcount > 0

    def is_blocked(self, ip: str) -> bool:
        row = self._one("SELECT expires_at FROM blocked_ips WHERE ip=?", (ip,))
        if not row:
            return False
        if row["expires_at"] and datetime.fromisoformat(row["expires_at"]) < now():
            self.unblock_ip(ip)
            return False
        return True

    def blocked_ips(self) -> list[dict]:
        return self._all("SELECT * FROM blocked_ips ORDER BY created_at DESC")

    def set_rate_limit(self, ip: str, rpm: int) -> None:
        self._exec("INSERT OR REPLACE INTO rate_limits (ip, requests_per_minute, created_at) VALUES (?,?,?)",
                   (ip, rpm, iso()))

    def rate_limit_for(self, ip: str) -> int | None:
        row = self._one("SELECT requests_per_minute FROM rate_limits WHERE ip=?", (ip,))
        return row["requests_per_minute"] if row else None

    def rate_limits(self) -> list[dict]:
        return self._all("SELECT * FROM rate_limits ORDER BY created_at DESC")

    # ------------------------------------------------------------------ alerts
    def add_alert(self, severity: str, title: str, message: str, incident_id: int | None) -> int:
        cur = self._exec("INSERT INTO alerts (ts, severity, title, message, incident_id) VALUES (?,?,?,?,?)",
                         (iso(), severity, title, message, incident_id))
        return cur.lastrowid

    def alerts(self, limit: int = 50) -> list[dict]:
        return self._all("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))

    # ------------------------------------------------------------------ stats
    def stats(self) -> dict:
        q = lambda sql: self._exec(sql).fetchone()[0]  # noqa: E731
        by_type = {r["attack_type"]: r["n"] for r in self._all(
            "SELECT attack_type, COUNT(*) AS n FROM detections GROUP BY attack_type")}
        by_severity = {r["severity"]: r["n"] for r in self._all(
            "SELECT severity, COUNT(*) AS n FROM incidents GROUP BY severity")}
        by_source = {r["source"]: r["n"] for r in self._all(
            "SELECT source, COUNT(*) AS n FROM detections GROUP BY source")}
        return {
            "detections": q("SELECT COUNT(*) FROM detections"),
            "incidents": q("SELECT COUNT(*) FROM incidents"),
            "open_incidents": q("SELECT COUNT(*) FROM incidents WHERE status IN ('open','awaiting_approval')"),
            "pending_approvals": q("SELECT COUNT(*) FROM actions WHERE status='awaiting_approval'"),
            "blocked_ips": q("SELECT COUNT(*) FROM blocked_ips"),
            "by_attack_type": by_type,
            "by_severity": by_severity,
            "by_source": by_source,
        }


def _row(row: sqlite3.Row) -> dict:
    data = dict(row)
    for key in ("rule_ids", "evidence", "args", "result", "verification", "details"):
        if key in data and isinstance(data[key], str):
            try:
                data[key] = json.loads(data[key])
            except ValueError:
                pass
    return data
