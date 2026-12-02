"""Streaming pipeline: log lines → events → hybrid detection → incidents → response agent."""

from __future__ import annotations

import asyncio
import json
import logging
from collections import deque
from pathlib import Path
from typing import Any

from fastapi import WebSocket

from microsoc.agent.graph import ResponseAgent
from microsoc.agent.risk import SEVERITY_RANK, assess
from microsoc.adaptive import AdaptiveLearner
from microsoc.correlation import Correlator
from microsoc.detection.hybrid import REPORT_THRESHOLD, HybridDetector
from microsoc.events import Event
from microsoc.parser import parse_line
from microsoc.store import Store

log = logging.getLogger(__name__)


class Broadcaster:
    """Fan-out of live updates to dashboard WebSocket clients."""

    def __init__(self):
        self.clients: set[WebSocket] = set()
        self.listeners: list = []  # in-process subscribers (plugins)

    def subscribe(self, callback) -> None:
        """``callback(kind, data)`` (sync or async) is called for every update."""
        self.listeners.append(callback)

    async def send(self, kind: str, data: Any) -> None:
        message = json.dumps({"type": kind, "data": data}, default=str)
        dead = []
        for ws in list(self.clients):
            try:
                await ws.send_text(message)
            except Exception:
                dead.append(ws)
        for ws in dead:
            self.clients.discard(ws)
        for callback in self.listeners:
            try:
                result = callback(kind, data)
                if asyncio.iscoroutine(result):
                    await result
            except Exception:
                log.exception("listener %s failed on %s", getattr(callback, "__module__", callback), kind)


class Pipeline:
    def __init__(self, store: Store, detector: HybridDetector, agent: ResponseAgent, broadcaster: Broadcaster,
                 learner: AdaptiveLearner | None = None):
        self.store, self.detector, self.agent, self.bus = store, detector, agent, broadcaster
        self.learner = learner or AdaptiveLearner(store)
        self.events_total = 0
        self.blocked_requests = 0
        self.recent: deque[dict] = deque(maxlen=200)
        self.correlator = Correlator(store)
        self._campaigns: dict[str, set[int]] = {}
        self._corr_task: asyncio.Task | None = None
        self._running: set[int] = set()
        self._tasks: set[asyncio.Task] = set()

    # ------------------------------------------------------------------ ingestion
    async def process_line(self, line: str) -> None:
        event = parse_line(line)
        if event is not None:
            await self.process_event(event)

    async def process_event(self, event: Event) -> None:
        self.events_total += 1
        item = {**event.to_dict(), "verdict": "clean"}
        if event.status in (403, 429) and (self.store.is_blocked(event.src_ip) or self.store.rate_limit_for(event.src_ip)):
            # Already contained: the firewall stopped it, don't open new incidents for it.
            self.blocked_requests += 1
            item["verdict"] = "blocked"
            self.recent.appendleft(item)
            await self.bus.send("event", item)
            return

        detections = await asyncio.to_thread(self.detector.inspect, event)
        detections = [d for d in self.learner.adjust(detections) if d.confidence >= REPORT_THRESHOLD]
        if detections:
            item["verdict"] = "threat"
            item["attack_types"] = sorted({d.attack_type.value for d in detections})
        self.recent.appendleft(item)
        await self.bus.send("event", item)

        for det in detections:
            incident_id, is_new = self.store.record_detection(det)
            await self.bus.send("detection", {**det.to_dict(), "incident_id": incident_id})
            if is_new or self._escalated(incident_id):
                self._schedule_run(incident_id)
        if detections:
            self._request_correlation()

    def _escalated(self, incident_id: int, campaigns: list[dict] | None = None) -> bool:
        inc = self.store.incident(incident_id)
        if inc is None or inc["status"] != "open" or incident_id in self._running:
            return False
        new_sev = assess(inc, campaigns=campaigns)["severity"]
        return SEVERITY_RANK[new_sev] > SEVERITY_RANK[inc["severity"]]

    # ------------------------------------------------------------------ correlation
    def _request_correlation(self) -> None:
        """Correlate at most about once a second, shortly after new detections."""
        if self._corr_task is None or self._corr_task.done():
            self._corr_task = asyncio.create_task(self._correlate(delay=0.5))

    async def _correlate(self, delay: float = 0.0) -> None:
        await asyncio.sleep(delay)
        try:
            result = await asyncio.to_thread(self.correlator.analyze)
        except Exception:
            log.exception("correlation failed")
            return
        for camp in result["campaigns"]:
            known = self._campaigns.setdefault(camp["id"], set())
            new = set(camp["incident_ids"]) - known
            if not new:
                continue
            first_time = not known
            known |= new
            for inc_id in sorted(new):
                self.store.audit("correlator", "campaign_linked", inc_id, campaign=camp["id"],
                                 description=camp["description"], ips=camp["ips"][:20])
                linked = [c for c in result["campaigns"] if inc_id in c["incident_ids"]]
                if self._escalated(inc_id, linked):
                    self._schedule_run(inc_id)
            if first_time:
                await self.bus.send("campaign", camp)

    # ------------------------------------------------------------------ agent
    def _spawn(self, coro) -> None:
        task = asyncio.create_task(coro)
        self._tasks.add(task)
        task.add_done_callback(self._tasks.discard)

    def _schedule_run(self, incident_id: int) -> None:
        # Mark as running *before* the task starts, so detections arriving in the
        # meantime can't start a second run for the same incident.
        if incident_id in self._running:
            return
        self._running.add(incident_id)
        self._spawn(self._run_agent(incident_id))

    async def _run_agent(self, incident_id: int) -> None:
        try:
            await self.agent.run(incident_id)
        except Exception:
            log.exception("agent run failed for incident %s", incident_id)
            self.store.audit("agent", "run_error", incident_id)
        finally:
            self._running.discard(incident_id)
        await self._announce(incident_id)

    async def _announce(self, incident_id: int) -> None:
        inc = self.store.incident(incident_id)
        await self.bus.send("incident", inc)
        pending = self.store.actions(incident_id, status="awaiting_approval")
        if pending:
            await self.bus.send("approval_requested", {"incident": inc, "actions": pending})

    async def decide(self, action_id: int, approve: bool, analyst: str, note: str) -> dict:
        action = self.agent.decide(action_id, approve, analyst, note)
        incident_id = action["incident_id"]
        await self.bus.send("action", action)
        if self.agent.ready_to_resume(incident_id):
            self._running.add(incident_id)
            self._spawn(self._resume(incident_id))
        return action

    async def _resume(self, incident_id: int) -> None:
        try:
            await self.agent.resume(incident_id)
        except Exception:
            log.exception("resume failed for incident %s", incident_id)
            self.store.audit("agent", "resume_error", incident_id)
        finally:
            self._running.discard(incident_id)
        await self._announce(incident_id)

    # ------------------------------------------------------------------ log tailing
    async def tail(self, path: Path, from_start: bool = False, poll: float = 0.5) -> None:
        """Follow a growing log file (like ``tail -f``), surviving rotation/truncation."""
        position = 0 if from_start or not path.exists() else path.stat().st_size
        buffer = ""
        while True:
            try:
                if path.exists():
                    size = path.stat().st_size
                    if size < position:  # truncated or rotated
                        position = 0
                    if size > position:
                        with path.open("r", encoding="utf-8", errors="replace") as fh:
                            fh.seek(position)
                            chunk = fh.read()
                            position = fh.tell()
                        buffer += chunk
                        *lines, buffer = buffer.split("\n")
                        for line in lines:
                            await self.process_line(line)
            except Exception:
                log.exception("error while tailing %s", path)
            await asyncio.sleep(poll)
