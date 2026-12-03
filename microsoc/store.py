"""SQLite persistence: detections, incidents, response actions, audit trail and the
simulated firewall state (blocklist + rate limits) that the demo app enforces.

Detections, incidents and firewall state are read and written only through this class. The backend
and the demo app are two processes that open the same SQLite file: the backend's MCP tools write the
firewall tables, and the demo app checks them on every request. That is how a "block" takes effect
without a real firewall.
"""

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

# One table per thing we must be able to show a judge or an analyst later: what was seen (detections,
# incidents), what was done (actions, audit_log), the simulated firewall (blocked_ips, rate_limits),
# alerts, and what analysts taught us (feedback, rule_feedback). List and dict columns hold JSON text.
SCHEMA = """
CREATE TABLE IF NOT EXISTS detections (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    incident_id INTEGER REFERENCES incidents(id),
    ts TEXT NOT NULL, src_ip TEXT NOT NULL, method TEXT, path TEXT, payload TEXT, status INTEGER,
    attack_type TEXT NOT NULL, source TEXT NOT NULL, confidence REAL NOT NULL,
    rule_ids TEXT, evidence TEXT, explanation TEXT
);
CREATE TABLE IF NOT EXISTS incidents (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL, updated_at TEXT NOT NULL,
    src_ip TEXT NOT NULL, attack_type TEXT NOT NULL,
    severity TEXT NOT NULL DEFAULT 'low', risk_score INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'open',
    detection_count INTEGER NOT NULL DEFAULT 0, max_confidence REAL NOT NULL DEFAULT 0,
    summary TEXT, reasoning TEXT, agent_thread TEXT, report TEXT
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
CREATE TABLE IF NOT EXISTS feedback (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts TEXT NOT NULL, incident_id INTEGER NOT NULL, src_ip TEXT NOT NULL,
    verdict TEXT NOT NULL, analyst TEXT, note TEXT
);
CREATE TABLE IF NOT EXISTS rule_feedback (
    rule_id TEXT PRIMARY KEY, tp INTEGER NOT NULL DEFAULT 0, fp INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_detections_incident ON detections(incident_id);
CREATE INDEX IF NOT EXISTS idx_incidents_lookup ON incidents(src_ip, attack_type, status);
"""

OPEN_STATES = ("open", "awaiting_approval")  # an incident in one of these states can still collect detections


def now() -> datetime:
    """Current time in UTC; every timestamp MicroSOC creates itself uses it."""
    return datetime.now(timezone.utc)


def iso(dt: datetime | None = None) -> str:
    """Time as ISO text, the way times are stored."""
    return (dt or now()).isoformat()


class Store:
    """The database, shared by the API, the pipeline, the agents and (in its own process) the demo app."""
    def __init__(self, path: str | Path = DEFAULT_DB):
        self.path = str(path)
        if self.path != ":memory:":
            Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        # check_same_thread=False: worker threads use this connection too, guarded by the lock below.
        # isolation_level=None: every statement commits at once, so the other process sees it.
        self._db = sqlite3.connect(self.path, check_same_thread=False, isolation_level=None)
        self._db.row_factory = sqlite3.Row
        self._db.execute("PRAGMA journal_mode=WAL")  # lets the demo app read while the backend writes
        self._db.executescript(SCHEMA)
        self._lock = threading.RLock()  # re-entrant: record_detection holds it and calls _exec again
        self._migrate()

    def _migrate(self) -> None:
        """Add columns introduced after a database was first created."""
        wanted = {"detections": {"explanation": "TEXT"}, "incidents": {"report": "TEXT"}}
        for table, cols in wanted.items():
            have = {r["name"] for r in self._db.execute(f"PRAGMA table_info({table})")}
            for col, kind in cols.items():
                if col not in have:
                    self._db.execute(f"ALTER TABLE {table} ADD COLUMN {col} {kind}")

    # ------------------------------------------------------------------ helpers
    def _exec(self, sql: str, params: tuple = ()) -> sqlite3.Cursor:
        """Run one statement. All values go in as parameters, never into the SQL text."""
        with self._lock:
            return self._db.execute(sql, params)

    def _one(self, sql: str, params: tuple = ()) -> dict | None:
        """First row as a dict, or None."""
        row = self._exec(sql, params).fetchone()
        return _row(row) if row else None

    def _all(self, sql: str, params: tuple = ()) -> list[dict]:
        """All rows as dicts."""
        return [_row(r) for r in self._exec(sql, params).fetchall()]

    # ------------------------------------------------------------------ audit
    def audit(self, actor: str, event: str, incident_id: int | None = None,
              action_id: int | None = None, **details: Any) -> None:
        """Add one line to the audit trail. Extra keyword arguments are stored as JSON details."""
        self._exec(
            "INSERT INTO audit_log (ts, actor, event, incident_id, action_id, details) VALUES (?,?,?,?,?,?)",
            (iso(), actor, event, incident_id, action_id, json.dumps(details, default=str)),
        )

    def audit_trail(self, incident_id: int | None = None, limit: int = 200) -> list[dict]:
        """One incident's events oldest first, or the newest events overall."""
        if incident_id is None:
            return self._all("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))
        return self._all("SELECT * FROM audit_log WHERE incident_id=? ORDER BY id", (incident_id,))

    # ------------------------------------------------------------------ detections → incidents
    def record_detection(self, det: Detection) -> tuple[int, bool]:
        """Store a detection and attach it to an open incident. Returns (incident_id, is_new)."""
        ev = det.event
        # Find-or-create must be one step, or two threads could open two incidents for the same attack.
        with self._lock:
            since = iso(now() - INCIDENT_WINDOW)
            # Same IP, same attack type, still open and active in the last 10 minutes = the same incident.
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
            # safe_payload has password values hidden, so no real password is written to the database.
            self._exec(
                "INSERT INTO detections (incident_id, ts, src_ip, method, path, payload, status, attack_type, "
                "source, confidence, rule_ids, evidence, explanation) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (incident_id, ev.timestamp.isoformat(), ev.src_ip, ev.method, ev.path, ev.safe_payload[:2000],
                 ev.status, det.attack_type.value, det.source, det.confidence,
                 json.dumps(det.rule_ids), json.dumps(det.evidence),
                 json.dumps(det.explanation) if det.explanation else None),
            )
            self._exec(
                "UPDATE incidents SET detection_count = detection_count + 1, "
                "max_confidence = MAX(max_confidence, ?), updated_at = ? WHERE id = ?",
                (det.confidence, iso(), incident_id),
            )
        return incident_id, is_new

    def detections(self, incident_id: int | None = None, limit: int = 100) -> list[dict]:
        """One incident's detections oldest first, or the newest detections overall."""
        if incident_id is None:
            return self._all("SELECT * FROM detections ORDER BY id DESC LIMIT ?", (limit,))
        return self._all("SELECT * FROM detections WHERE incident_id=? ORDER BY id LIMIT ?", (incident_id, limit))

    def detections_since(self, minutes: int, limit: int = 5000) -> list[dict]:
        """Recent detections without the payload text: the input of the correlator."""
        since = iso(now() - timedelta(minutes=minutes))
        return self._all("SELECT id, incident_id, ts, src_ip, path, attack_type, source, confidence FROM detections "
                         "WHERE ts >= ? ORDER BY id DESC LIMIT ?", (since, limit))

    def ip_history(self, ip: str) -> dict:
        """Everything seen from one IP. The Investigator uses it to spot repeat offenders."""
        incs = self._all("SELECT id, attack_type, severity, status, created_at FROM incidents WHERE src_ip=? "
                         "ORDER BY id", (ip,))
        first = self._one("SELECT MIN(ts) AS first_seen, COUNT(*) AS n FROM detections WHERE src_ip=?", (ip,))
        return {"ip": ip, "incidents": incs, "detections": first["n"] if first else 0,
                "first_seen": first["first_seen"] if first else None,
                "attack_types": sorted({i["attack_type"] for i in incs})}

    def incident(self, incident_id: int) -> dict | None:
        """One incident, or None."""
        return self._one("SELECT * FROM incidents WHERE id=?", (incident_id,))

    def incidents(self, status: str | None = None, limit: int = 100) -> list[dict]:
        """Newest incidents, optionally only one status."""
        if status:
            return self._all("SELECT * FROM incidents WHERE status=? ORDER BY id DESC LIMIT ?", (status, limit))
        return self._all("SELECT * FROM incidents ORDER BY id DESC LIMIT ?", (limit,))

    def query_incidents(self, attack_type: str | None = None, status: str | None = None, severity: str | None = None,
                        ip: str | None = None, since_minutes: int | None = None, limit: int = 20) -> list[dict]:
        """Incident search with optional filters, used by the copilot."""
        sql, params = ("SELECT id, created_at, updated_at, src_ip, attack_type, severity, risk_score, status, "
                       "detection_count, summary FROM incidents WHERE 1=1"), []
        # Column names come from this fixed list; the user's values stay parameters.
        for col, val in (("attack_type", attack_type), ("status", status), ("severity", severity), ("src_ip", ip)):
            if val:
                sql += f" AND {col}=?"
                params.append(val)
        if since_minutes:
            sql += " AND updated_at >= ?"
            params.append(iso(now() - timedelta(minutes=since_minutes)))
        sql += " ORDER BY id DESC LIMIT ?"
        params.append(limit)
        return self._all(sql, tuple(params))

    def top_attackers(self, since_minutes: int | None = None, limit: int = 5) -> list[dict]:
        """IPs with the most detections, for the copilot."""
        sql, params = ("SELECT src_ip, COUNT(*) AS detections, COUNT(DISTINCT attack_type) AS attack_types, "
                       "GROUP_CONCAT(DISTINCT attack_type) AS types, MAX(ts) AS last_seen FROM detections"), []
        if since_minutes:
            sql += " WHERE ts >= ?"
            params.append(iso(now() - timedelta(minutes=since_minutes)))
        sql += " GROUP BY src_ip ORDER BY detections DESC LIMIT ?"
        params.append(limit)
        return self._all(sql, tuple(params))

    def update_incident(self, incident_id: int, **fields: Any) -> None:
        """Change some columns of an incident. Column names come from our own code, never from a request."""
        if not fields:
            return
        fields["updated_at"] = iso()
        cols = ", ".join(f"{k}=?" for k in fields)
        self._exec(f"UPDATE incidents SET {cols} WHERE id=?", (*fields.values(), incident_id))

    # ------------------------------------------------------------------ actions
    def add_action(self, incident_id: int, tool: str, args: dict, reasoning: str,
                   requires_approval: bool) -> int:
        """Store an action the planner proposed. If it needs approval it waits, otherwise it may run."""
        cur = self._exec(
            "INSERT INTO actions (incident_id, created_at, updated_at, tool, args, requires_approval, status, reasoning) "
            "VALUES (?,?,?,?,?,?,?,?)",
            (incident_id, iso(), iso(), tool, json.dumps(args), int(requires_approval),
             "awaiting_approval" if requires_approval else "approved", reasoning),
        )
        return cur.lastrowid

    def action(self, action_id: int) -> dict | None:
        """One action, or None."""
        return self._one("SELECT * FROM actions WHERE id=?", (action_id,))

    def actions(self, incident_id: int | None = None, status: str | None = None, limit: int = 200) -> list[dict]:
        """Actions, newest first, filtered by incident and/or status."""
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
        """Change some columns of an action (status, result, verification, ...)."""
        for key in ("args", "result", "verification"):  # dict columns are stored as JSON
            if key in fields and not isinstance(fields[key], str):
                fields[key] = json.dumps(fields[key], default=str)
        fields["updated_at"] = iso()
        cols = ", ".join(f"{k}=?" for k in fields)
        self._exec(f"UPDATE actions SET {cols} WHERE id=?", (*fields.values(), action_id))

    # ------------------------------------------------------------------ simulated firewall
    def block_ip(self, ip: str, reason: str, minutes: int | None) -> None:
        """Block an IP for some minutes; None means no end. Blocking again replaces the old entry."""
        expires = iso(now() + timedelta(minutes=minutes)) if minutes else None
        self._exec("INSERT OR REPLACE INTO blocked_ips (ip, reason, created_at, expires_at) VALUES (?,?,?,?)",
                   (ip, reason, iso(), expires))

    def unblock_ip(self, ip: str) -> bool:
        """Lift a block. True if the IP was blocked."""
        return self._exec("DELETE FROM blocked_ips WHERE ip=?", (ip,)).rowcount > 0

    def is_blocked(self, ip: str) -> bool:
        """True while a block is active. The demo app asks this on every request."""
        row = self._one("SELECT expires_at FROM blocked_ips WHERE ip=?", (ip,))
        if not row:
            return False
        if row["expires_at"] and datetime.fromisoformat(row["expires_at"]) < now():
            self.unblock_ip(ip)  # expired: clean it up on first use, so no timer is needed
            return False
        return True

    def blocked_ips(self) -> list[dict]:
        """Rows of the blocklist, newest first."""
        return self._all("SELECT * FROM blocked_ips ORDER BY created_at DESC")

    def set_rate_limit(self, ip: str, rpm: int) -> None:
        """Limit an IP to some requests per minute; replaces an older limit."""
        self._exec("INSERT OR REPLACE INTO rate_limits (ip, requests_per_minute, created_at) VALUES (?,?,?)",
                   (ip, rpm, iso()))

    def rate_limit_for(self, ip: str) -> int | None:
        """The IP's limit in requests per minute, or None."""
        row = self._one("SELECT requests_per_minute FROM rate_limits WHERE ip=?", (ip,))
        return row["requests_per_minute"] if row else None

    def rate_limits(self) -> list[dict]:
        """All rate limits, newest first."""
        return self._all("SELECT * FROM rate_limits ORDER BY created_at DESC")

    def remove_rate_limit(self, ip: str) -> bool:
        """Lift a rate limit. True if there was one."""
        return self._exec("DELETE FROM rate_limits WHERE ip=?", (ip,)).rowcount > 0

    # ------------------------------------------------------------------ analyst feedback
    def add_feedback(self, incident_id: int, src_ip: str, verdict: str, analyst: str, note: str) -> None:
        """Store an analyst's verdict on an incident."""
        self._exec("INSERT INTO feedback (ts, incident_id, src_ip, verdict, analyst, note) VALUES (?,?,?,?,?,?)",
                   (iso(), incident_id, src_ip, verdict, analyst, note))

    def feedback(self, limit: int = 50) -> list[dict]:
        """Newest verdicts."""
        return self._all("SELECT * FROM feedback ORDER BY id DESC LIMIT ?", (limit,))

    def bump_rule_feedback(self, rule_id: str, tp: bool) -> None:
        """Add one true or false positive to a rule's count; creates the row the first time."""
        col = "tp" if tp else "fp"  # only these two column names are possible
        self._exec(f"INSERT INTO rule_feedback (rule_id, {col}) VALUES (?, 1) "
                   f"ON CONFLICT(rule_id) DO UPDATE SET {col} = {col} + 1", (rule_id,))

    def rule_feedback(self) -> list[dict]:
        """True/false positive counts per rule; adaptive learning turns them into weights."""
        return self._all("SELECT * FROM rule_feedback ORDER BY rule_id")

    def false_positive_count(self, ip: str) -> int:
        """How often analysts marked an incident from this IP as a false positive."""
        return self._exec("SELECT COUNT(*) FROM feedback WHERE src_ip=? AND verdict='false_positive'", (ip,)).fetchone()[0]

    def review_ips(self, min_fp: int) -> list[dict]:
        """IPs with at least min_fp false positives: they go to a human first."""
        return self._all("SELECT src_ip, COUNT(*) AS false_positives FROM feedback WHERE verdict='false_positive' "
                         "GROUP BY src_ip HAVING COUNT(*) >= ? ORDER BY 2 DESC", (min_fp,))

    # ------------------------------------------------------------------ alerts
    def add_alert(self, severity: str, title: str, message: str, incident_id: int | None) -> int:
        """Store an alert and return its id; the verifier checks that id."""
        cur = self._exec("INSERT INTO alerts (ts, severity, title, message, incident_id) VALUES (?,?,?,?,?)",
                         (iso(), severity, title, message, incident_id))
        return cur.lastrowid

    def alerts(self, limit: int = 50) -> list[dict]:
        """Newest alerts."""
        return self._all("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))

    # ------------------------------------------------------------------ stats
    def stats(self) -> dict:
        """Totals for the dashboard tiles and charts."""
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
    """SQLite row to dict, with the JSON text columns turned back into lists and dicts."""
    data = dict(row)
    for key in ("rule_ids", "evidence", "args", "result", "verification", "details", "explanation"):
        if key in data and isinstance(data[key], str):
            try:
                data[key] = json.loads(data[key])
            except ValueError:
                pass  # not JSON: keep the text as it is
    return data
