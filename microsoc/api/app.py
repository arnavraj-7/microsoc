"""MicroSOC backend: REST API + WebSocket for the dashboard.

Run:  uvicorn microsoc.api.app:app --port 8000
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

from microsoc import plugin_api
from microsoc.adaptive import AdaptiveLearner
from microsoc.agent import planner, verify
from microsoc.agent.graph import ResponseAgent
from microsoc.agent.tools import ToolClient
from microsoc.api.pipeline import Broadcaster, Pipeline
from microsoc.copilot import Copilot
from microsoc.correlation import Correlator
from microsoc.detection.hybrid import HybridDetector
from microsoc.store import Store

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")

ACCESS_LOG = Path(os.environ.get("MICROSOC_ACCESS_LOG", "logs/access.log"))
CHECKPOINT_DB = os.environ.get("MICROSOC_CHECKPOINT_DB", "data/checkpoints.db")
TAIL_FROM_START = os.environ.get("MICROSOC_TAIL_FROM_START", "0") == "1"
DASHBOARD_DIST = Path(__file__).resolve().parents[2] / "dashboard" / "dist"


@asynccontextmanager
async def lifespan(app: FastAPI):
    Path(CHECKPOINT_DB).parent.mkdir(parents=True, exist_ok=True)
    store = Store()
    detector = HybridDetector()
    tools = ToolClient(store)
    learner, correlator = AdaptiveLearner(store), Correlator(store)
    async with AsyncSqliteSaver.from_conn_string(CHECKPOINT_DB) as saver:
        agent = ResponseAgent(store, saver, tools=tools, correlator=correlator, learner=learner)
        pipeline = Pipeline(store, detector, agent, Broadcaster(), learner=learner)
        pipeline.correlator = correlator
        app.state.store, app.state.pipeline, app.state.detector = store, pipeline, detector
        app.state.tools, app.state.agent, app.state.learner = tools, agent, learner
        app.state.copilot = Copilot(store, correlator, learner)
        ctx = plugin_api.PluginContext(app, store, pipeline, detector, tools)
        await plugin_api.start(ctx, PLUGINS)
        try:  # resilience: finish agent runs interrupted by a crash or restart
            recovered = await agent.recover()
            if recovered:
                logging.getLogger("microsoc").info("recovered agent runs for incidents %s", recovered)
        except Exception:
            logging.getLogger("microsoc").exception("agent recovery failed")
        tail_task = asyncio.create_task(pipeline.tail(ACCESS_LOG, from_start=TAIL_FROM_START))
        logging.getLogger("microsoc").info("MicroSOC up: detector=%s, plugins=%s, tailing %s", detector.mode,
                                           [p.__name__.rsplit(".", 1)[-1] for p in PLUGINS], ACCESS_LOG)
        try:
            yield
        finally:
            tail_task.cancel()
            await plugin_api.stop(ctx, PLUGINS)


app = FastAPI(title="MicroSOC", version="0.2.0", lifespan=lifespan)
app.add_middleware(CORSMiddleware, allow_origins=["http://localhost:5173", "http://127.0.0.1:5173"],
                   allow_methods=["*"], allow_headers=["*"])

# Optional features (microsoc/plugins/*). Routers must be added before the dashboard mount below.
PLUGINS = plugin_api.discover()
for _plugin in PLUGINS:
    if hasattr(_plugin, "router"):
        app.include_router(_plugin.router, prefix="/api")


def _store(): return app.state.store  # noqa: E704
def _pipe(): return app.state.pipeline  # noqa: E704


class Decision(BaseModel):
    approve: bool
    analyst: str = Field(min_length=1, max_length=80)
    note: str = Field(default="", max_length=500)


class IngestBody(BaseModel):
    lines: list[str] = Field(max_length=5000)


class Feedback(BaseModel):
    verdict: Literal["true_positive", "false_positive"]
    analyst: str = Field(min_length=1, max_length=80)
    note: str = Field(default="", max_length=500)


class Question(BaseModel):
    question: str = Field(min_length=1, max_length=500)


@app.get("/api/health")
async def health():
    """Component status: detector, LLM, tool circuit breakers, demo app reachability."""
    import httpx

    try:
        async with httpx.AsyncClient(timeout=1.5) as client:
            demo_ok = (await client.get(f"{verify.DEMO_APP_URL}/health")).status_code == 200
    except httpx.HTTPError:
        demo_ok = False
    tools = app.state.tools
    return {
        "detector": app.state.detector.mode,
        "llm": f"groq:{planner.GROQ_MODEL} (fallback {planner.FALLBACK_MODEL})" if os.environ.get("GROQ_API_KEY")
        else "playbook only (no GROQ_API_KEY)",
        "tools": {"circuits": tools.circuit_state(), **tools.stats},
        "demo_app": "up" if demo_ok else "down (live block probes skipped)",
        "plugins": [p.__name__.rsplit(".", 1)[-1] for p in PLUGINS],
    }


@app.get("/api/correlation")
def correlation():
    return _pipe().correlator.analyze()


@app.post("/api/incidents/{incident_id}/feedback")
async def feedback(incident_id: int, body: Feedback):
    """Analyst verdict. False positives are rolled back; both verdicts tune the detectors."""
    try:
        result = await asyncio.to_thread(app.state.learner.record, incident_id, body.verdict, body.analyst, body.note)
    except ValueError as exc:
        raise HTTPException(404, str(exc)) from exc
    if body.verdict == "false_positive":
        result["rolled_back"] = await app.state.agent.rollback(incident_id, body.analyst, body.note)
    await _pipe().bus.send("incident", _store().incident(incident_id))
    return result


@app.get("/api/adaptive")
def adaptive():
    return app.state.learner.summary()


@app.post("/api/copilot")
async def copilot(body: Question):
    return await app.state.copilot.ask(body.question)


@app.get("/api/plugins")
def plugins():
    return [p.__name__.rsplit(".", 1)[-1] for p in PLUGINS]


@app.get("/api/stats")
def stats():
    p = _pipe()
    return {**_store().stats(), "events_total": p.events_total, "blocked_requests": p.blocked_requests,
            "detector_mode": app.state.detector.mode}


@app.get("/api/events")
def recent_events(limit: int = 100):
    return list(_pipe().recent)[:limit]


@app.get("/api/detections")
def detections(limit: int = 100):
    return _store().detections(limit=limit)


@app.get("/api/incidents")
def incidents(status: str | None = None, limit: int = 100):
    return _store().incidents(status=status, limit=limit)


@app.get("/api/incidents/{incident_id}")
def incident_detail(incident_id: int):
    s = _store()
    inc = s.incident(incident_id)
    if inc is None:
        raise HTTPException(404, "incident not found")
    return {"incident": inc, "detections": s.detections(incident_id, limit=50),
            "actions": s.actions(incident_id), "timeline": s.audit_trail(incident_id),
            "campaigns": _pipe().correlator.campaigns_for(incident_id)}


@app.post("/api/incidents/{incident_id}/report")
async def incident_report(incident_id: int):
    result = await app.state.tools.call("create_incident_report", {"incident_id": incident_id})
    if not result.get("ok"):
        raise HTTPException(404, result.get("error", "report failed"))
    return result


@app.get("/api/actions")
def actions(status: str | None = None, limit: int = 200):
    return _store().actions(status=status, limit=limit)


@app.post("/api/actions/{action_id}/decision")
async def decide(action_id: int, body: Decision):
    try:
        return await _pipe().decide(action_id, body.approve, body.analyst, body.note)
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.get("/api/alerts")
def alerts(limit: int = 50):
    return _store().alerts(limit)


@app.get("/api/firewall")
def firewall():
    s = _store()
    return {"blocked": s.blocked_ips(), "rate_limits": s.rate_limits()}


@app.get("/api/audit")
def audit(limit: int = 200):
    return _store().audit_trail(limit=limit)


@app.post("/api/ingest")
async def ingest(body: IngestBody):
    for line in body.lines:
        await _pipe().process_line(line)
    return {"ingested": len(body.lines)}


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
        bus.clients.discard(ws)


if DASHBOARD_DIST.exists():
    app.mount("/", StaticFiles(directory=DASHBOARD_DIST, html=True), name="dashboard")
