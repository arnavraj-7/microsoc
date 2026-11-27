# MicroSOC

**Agentic AI-Powered Security Operations Center**: SYNAPSE, 2nd & 3rd Years – PS 04.

MicroSOC turns raw web logs into actionable security intelligence. A hybrid detector
(rule engine + BiLSTM) flags attacks, an AI agent plans a response with reasoning,
a human approves critical actions, the action runs through MCP tools, and a verifier
confirms it actually took effect. Everything lands in an audit trail and on a live dashboard.

```
demo app ──access.log──▶ parser ─▶ hybrid detector (rules + BiLSTM) ─▶ incidents (SQLite)
                                                                          │
dashboard ◀── WebSocket ◀── audit trail ◀── verifier ◀── MCP tools ◀── response agent (LangGraph)
                                                            ▲               │ block_ip?
                                                            └── analyst approval ◀┘
```

## How it works

| Stage | Where | What it does |
|---|---|---|
| Ingest | `microsoc/parser.py`, `microsoc/api/pipeline.py` | Tails `logs/access.log` (JSON lines or Combined Log Format) into `Event`s |
| Rules | `microsoc/detection/rules.py` | OWASP CRS-style signatures (SQLi, XSS, traversal) + per-IP windows (brute force, scan, flood) |
| LSTM | `microsoc/detection/lstm/` | Char-level BiLSTM + attention over the request payload → normal / sqli / xss / abnormal |
| Fusion | `microsoc/detection/hybrid.py` | Combines rule and model confidence; model-only hits catch obfuscated payloads |
| Storage | `microsoc/store.py` | Detections, incidents, actions, audit log, simulated firewall state |
| MCP tools | `microsoc/mcp_server.py` | `block_ip`, `unblock_ip`, `rate_limit`, `send_alert`, `check_ip_status`, `get_incident`, `create_incident_report` |
| Agent | `microsoc/agent/` | LangGraph: assess → plan → approval ⏸ → execute → verify → finalize |
| API | `microsoc/api/app.py` | REST + WebSocket for the dashboard |
| Dashboard | `dashboard/` | React + Tailwind + Recharts |
| Demo app | `demo_app/app.py` | Shop app that produces logs and enforces the simulated firewall (403 / 429) |

**Human-in-the-loop:** `block_ip` always pauses the agent with LangGraph `interrupt()`.
State is checkpointed in SQLite, so a pending approval survives a backend restart.

**Planner:** with `GROQ_API_KEY` set, Llama 3.3 70B (Groq) writes the summary, reasoning
and action plan as structured output. The plan is validated in code (allow-listed tools,
only the incident's own IP, bounded arguments). Without a key, or if the call fails,
a deterministic playbook is used.

**Verification:** after an action runs, the verifier checks firewall state through MCP and,
for blocks, sends a probe request to the demo app *as the blocked IP* and expects HTTP 403.

All actions are **simulated**. They only change MicroSOC's own firewall tables.

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate                       # Linux/macOS: source .venv/bin/activate
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt

# train the payload model (writes models/payload_lstm.pt)
python -m microsoc.detection.lstm.train --data synth          # quick bootstrap, no download
python -m microsoc.detection.lstm.train --data csic --epochs 8  # real data, see below

cd dashboard && npm install && npm run build && cd ..
```

Optional `.env` / environment variables:

| Variable | Default | Purpose |
|---|---|---|
| `GROQ_API_KEY` | unset | Enables the LLM planner |
| `MICROSOC_DB` | `data/microsoc.db` | Main SQLite database |
| `MICROSOC_ACCESS_LOG` | `logs/access.log` | Log file the backend tails and the demo app writes |
| `MICROSOC_PROTECTED_IPS` | `127.0.0.1,::1` | IPs the tools refuse to block |

### CSIC 2010 dataset

Put `normalTrafficTraining.txt`, `normalTrafficTest.txt` and `anomalousTrafficTest.txt`
in `data/raw/csic2010/`, then run the `--data csic` training command above.

## Run

```bash
python -m demo_app.app                          # terminal 1: demo app on :5000
uvicorn microsoc.api.app:app --port 8000        # terminal 2: backend + dashboard on :8000
```

Open http://127.0.0.1:8000. Send traffic to http://127.0.0.1:5000 with an
`X-Forwarded-For` header to simulate different source IPs, for example:

```bash
curl -H "X-Forwarded-For: 203.0.113.7" "http://127.0.0.1:5000/products?id=1'%20OR%20'1'='1"
```

For dashboard development, run `npm run dev` in `dashboard/` (it proxies `/api` and `/ws` to :8000).

Run `python -m microsoc.mcp_server` to expose the tools over stdio to any MCP client.

## Tests

```bash
pytest
```

The LSTM tests are skipped until `models/payload_lstm.pt` exists.

## Status

**Core requirements: done**
- [x] Hybrid detection: rule engine + BiLSTM with score fusion
- [x] Attack classification: SQLi, XSS, brute force, abnormal (scan / traversal / flood)
- [x] Agentic response system: alerts, simulated IP blocking, rate limiting
- [x] MCP integration: tool server used by the agent
- [x] Human-in-the-loop approval with agent reasoning
- [x] Live dashboard
- [x] Incident logging, action verification and audit trail

**Next**
- [ ] Train and evaluate on CSIC 2010 (current weights come from synthetic data only)
- [ ] Bonus protocols: multi-agent collaboration, threat correlation, adaptive learning, explainability, retry on failed responses, resilience
- [ ] Extra features (attack simulator UI, ATT&CK mapping, GeoIP map, Telegram approvals, ...)
