"""MicroSOC backend: REST API + WebSocket for the dashboard.

Run:  uvicorn microsoc.api.app:app --port 8000

``lifespan`` builds every part once at startup (store, detector, agents, pipeline, copilot, plugins)
and starts following the access log. The routes are thin: they read the store, or pass the work to
the pipeline, the agents, the learner or the copilot. The React dashboard in ``dashboard/`` calls them.
"""

from __future__ import annotations

import asyncio
import logging
import os
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Literal

from fastapi import FastAPI, HTTPException, WebSocket, WebSocketDisconnect
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from langgraph.checkpoint.sqlite.aio import AsyncSqliteSaver
from pydantic import BaseModel, Field

from microsoc import llm, plugin_api
from microsoc.adaptive import AdaptiveLearner
from microsoc.agent import verify
from microsoc.agent.graph import ResponseAgent
from microsoc.agent.tools import ToolClient
from microsoc.api.pipeline import Broadcaster, Pipeline
from microsoc.copilot import Copilot
from microsoc.correlation import Correlator
from microsoc.detection.hybrid import HybridDetector
from microsoc.store import Store

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

# Paths come from the environment so tests and Docker can use their own files.
ACCESS_LOG = Path(os.environ.get("MICROSOC_ACCESS_LOG", "logs/access.log"))
CHECKPOINT_DB = os.environ.get("MICROSOC_CHECKPOINT_DB", "data/checkpoints.db")  # paused agent runs are saved here
TAIL_FROM_START = os.environ.get("MICROSOC_TAIL_FROM_START", "0") == "1"  # 1 = also read lines already in the log
DASHBOARD_DIST = Path(__file__).resolve().parents[2] / "dashboard" / "dist"  # output of `npm run build`


@asynccontextmanager
async def lifespan(app: FastAPI):
    """Build the parts in dependency order, run the app, then stop the background tasks."""
    Path(CHECKPOINT_DB).parent.mkdir(parents=True, exist_ok=True)
    store = Store()  # SQLite file, also opened by the demo app to read the firewall tables
    detector = HybridDetector()  # rules + both LSTMs; loads the model weights
    tools = ToolClient(store)  # the agents reach every action through this MCP client
    learner, correlator = AdaptiveLearner(store), Correlator(store)
    # The checkpointer saves the agent graph after each step, so a pending approval survives a restart.
    async with AsyncSqliteSaver.from_conn_string(CHECKPOINT_DB) as saver:
        agent = ResponseAgent(store, saver, tools=tools, correlator=correlator, learner=learner)
        pipeline = Pipeline(store, detector, agent, Broadcaster(), learner=learner)
        # Share one correlator, so the pipeline and the agents see the same campaigns.
        pipeline.correlator = correlator
        # app.state is how the routes below (and plugin routes) reach these objects.
        app.state.store, app.state.pipeline, app.state.detector = store, pipeline, detector
        app.state.tools, app.state.agent, app.state.learner = tools, agent, learner
        app.state.copilot = Copilot(store, correlator, learner)
        ctx = plugin_api.PluginContext(app, store, pipeline, detector, tools)
        await plugin_api.start(ctx, PLUGINS)  # runs each plugin's setup(), e.g. adds the honeypot rule
        try:  # resilience: finish agent runs interrupted by a crash or restart
            recovered = await agent.recover()
            if recovered:
                logging.getLogger("microsoc").info("recovered agent runs for incidents %s", recovered)
        except Exception:
            logging.getLogger("microsoc").exception("agent recovery failed")
        # Start reading the log only now, when everything that handles an event is ready.
        tail_task = asyncio.create_task(pipeline.tail(ACCESS_LOG, from_start=TAIL_FROM_START))
        logging.getLogger("microsoc").info("MicroSOC up: detector=%s, plugins=%s, tailing %s", detector.mode,
                                           [p.__name__.rsplit(".", 1)[-1] for p in PLUGINS], ACCESS_LOG)
        try:
            yield  # the app serves requests here until shutdown
        finally:
            tail_task.cancel()
            await plugin_api.stop(ctx, PLUGINS)


app = FastAPI(title="MicroSOC", version="0.2.0", lifespan=lifespan)
# The Vite dev server runs on another port, so the browser needs CORS permission to call this API.
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
                   allow_methods=["*"], allow_headers=["*"])

# Optional features (microsoc/plugins/*). Routers must be added before the dashboard mount below.
PLUGINS = plugin_api.discover()
for _plugin in PLUGINS:
    if hasattr(_plugin, "router"):
        app.include_router(_plugin.router, prefix="/api")


# Short ways to reach the shared objects inside routes.
def _store(): return app.state.store  # noqa: E704
def _pipe(): return app.state.pipeline  # noqa: E704


# Request bodies. Pydantic rejects a bad or oversized body with HTTP 422 before the route runs.
# Decision: an analyst approves or rejects one proposed action.
class Decision(BaseModel):
    approve: bool
    analyst: str = Field(min_length=1, max_length=80)
    note: str = Field(default="", max_length=500)


# Raw log lines pushed over HTTP instead of read from the log file.
class IngestBody(BaseModel):
    lines: list[str] = Field(max_length=5000)


# The analyst's verdict on an incident; it feeds adaptive learning.
class Feedback(BaseModel):
    verdict: Literal["true_positive", "false_positive"]
    analyst: str = Field(min_length=1, max_length=80)
    note: str = Field(default="", max_length=500)


# One earlier message of the same chat, so the copilot can follow up ("and the second one?").
class Turn(BaseModel):
    role: Literal["user", "assistant"]
    text: str = Field(max_length=4000)


# A plain-English question for the copilot, with the chat so far (oldest first).
class Question(BaseModel):
    question: str = Field(min_length=1, max_length=500)
    history: list[Turn] = Field(default=[], max_length=40)


@app.get("/api/health")
async def health():
    """Component status: detector, LLM, tool circuit breakers, demo app reachability."""
    # Imported here because only this route needs an HTTP client.
    import httpx

    try:
        # Short timeout: a dead demo app must not make the health page hang.
        async with httpx.AsyncClient(timeout=1.5) as client:
            probe = {"X-MicroSOC-Probe": "1"}  # our own check, not visitor traffic
            demo_ok = (await client.get(f"{verify.DEMO_APP_URL}/health", headers=probe)).status_code == 200
    except httpx.HTTPError:
        demo_ok = False
    tools = app.state.tools
    return {
        "detector": app.state.detector.mode,
        "llm": llm.describe(),
        "tools": {"circuits": tools.circuit_state(), **tools.stats},  # circuit breaker states, call counters
        "demo_app": "up" if demo_ok else "down (live block probes skipped)",
        "plugins": [p.__name__.rsplit(".", 1)[-1] for p in PLUGINS],
    }


# Attack graph and campaigns for the dashboard.
@app.get("/api/correlation")
def correlation():
    return _pipe().correlator.analyze()


@app.post("/api/incidents/{incident_id}/feedback")
async def feedback(incident_id: int, body: Feedback):
    """Analyst verdict. False positives are rolled back; both verdicts tune the detectors."""
    try:
        # The learner does blocking database and file work, so it runs in a thread.
        result = await asyncio.to_thread(app.state.learner.record, incident_id, body.verdict, body.analyst, body.note)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc
    if body.verdict == "false_positive":
        # The verdict says we were wrong: undo the block or rate limit through the MCP tools.
        result["rolled_back"] = await app.state.agent.rollback(incident_id, body.analyst, body.note)
    # Tell open dashboards, so they show the new status at once.
    await _pipe().bus.send("incident", _store().incident(incident_id))
    return result


# What analyst feedback has taught: rule weights, recent verdicts, IPs under review.
@app.get("/api/adaptive")
def adaptive():
    return app.state.learner.summary()


# Read-only question answering; it can never change anything.
@app.post("/api/copilot")
async def copilot(body: Question):
    return await app.state.copilot.ask(body.question, [t.model_dump() for t in body.history])


# Names of the plugins that loaded.
@app.get("/api/plugins")
def plugins():
    return [p.__name__.rsplit(".", 1)[-1] for p in PLUGINS]


# Totals for the stat tiles. Event counters live in memory, so they restart from zero with the backend.
@app.get("/api/stats")
def stats():
    p = _pipe()
    return {**_store().stats(), "events_total": p.events_total, "blocked_requests": p.blocked_requests,
            "detector_mode": app.state.detector.mode}


# Newest requests, clean ones included (kept in memory, not in the database).
@app.get("/api/events")
def recent_events(limit: int = 100):
    return list(_pipe().recent)[:limit]


# Newest detections across all incidents.
@app.get("/api/detections")
def detections(limit: int = 100):
    return _store().detections(limit=limit)


# Incident list, optionally only one status.
@app.get("/api/incidents")
def incidents(status: str | None = None, limit: int = 100):
    return _store().incidents(status=status, limit=limit)


# Everything the incident panel shows: evidence, actions, agents' notes, campaigns.
@app.get("/api/incidents/{incident_id}")
def incident_detail(incident_id: int):
    s = _store()
    inc = s.incident(incident_id)
    if inc is None:
        raise HTTPException(404, "incident not found")
    return {"incident": inc, "detections": s.detections(incident_id, limit=50),
            "actions": s.actions(incident_id), "timeline": s.audit_trail(incident_id),
            "campaigns": _pipe().correlator.campaigns_for(incident_id)}


# Build the markdown report through the same MCP tool the Reporter agent uses.
@app.post("/api/incidents/{incident_id}/report")
async def incident_report(incident_id: int):
    result = await app.state.tools.call("create_incident_report", {"incident_id": incident_id})
    if not result.get("ok"):
        raise HTTPException(404, result.get("error", "report failed"))
    return result


# Proposed and executed actions; status=awaiting_approval is the approval queue.
@app.get("/api/actions")
def actions(status: str | None = None, limit: int = 200):
    return _store().actions(status=status, limit=limit)


# Human in the loop: approve or reject. When the last pending action is decided, the agents resume.
@app.post("/api/actions/{action_id}/decision")
async def decide(action_id: int, body: Decision):
    try:
        return await _pipe().decide(action_id, body.approve, body.analyst, body.note)
    except ValueError as exc:
        # 409: the action does not exist or was already decided (dashboard and Telegram can race).
        raise HTTPException(409, str(exc)) from exc


# Alerts raised by the send_alert tool.
@app.get("/api/alerts")
def alerts(limit: int = 50):
    return _store().alerts(limit)


# Current simulated firewall: blocked IPs and rate limits.
@app.get("/api/firewall")
def firewall():
    s = _store()
    return {"blocked": s.blocked_ips(), "rate_limits": s.rate_limits()}


# Audit trail across all incidents, newest first.
@app.get("/api/audit")
def audit(limit: int = 200):
    return _store().audit_trail(limit=limit)


# Push log lines directly, without the log file. The API tests use this route.
@app.post("/api/ingest")
async def ingest(body: IngestBody):
    for line in body.lines:
        await _pipe().process_line(line)
    return {"ingested": len(body.lines)}


# Live updates: the pipeline's Broadcaster writes to every socket registered here.
@app.websocket("/ws")
async def live(ws: WebSocket):
    await ws.accept()
    bus = _pipe().bus
    bus.clients.add(ws)
    try:
        while True:
            await ws.receive_text()  # keep-alive; client messages are ignored
    except WebSocketDisconnect:
        pass
    finally:
        bus.clients.discard(ws)  # always unregister, also after an error


# Mounted last on purpose: "/" matches every path, so a mount before the routes would hide the API.
if DASHBOARD_DIST.exists():
    app.mount("/", StaticFiles(directory=DASHBOARD_DIST, html=True), name="dashboard")
