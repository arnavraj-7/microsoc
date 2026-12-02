# MicroSOC

**Agentic AI-Powered Security Operations Center**: SYNAPSE, 2nd & 3rd Years – PS 04.

MicroSOC turns raw web logs into actionable security intelligence. A hybrid detector
(rule engine + two LSTMs) flags attacks and explains why, a team of AI agents investigates and
plans a response with reasoning, a human approves critical actions, the actions run through
MCP tools, and a verifier confirms they actually took effect. Everything lands in an audit
trail and on a live dashboard.

```
demo app ──access.log──▶ parser ─▶ hybrid detector ─▶ adaptive weights ─▶ incidents (SQLite) ─▶ correlator
                                   rules + payload BiLSTM                                         (campaigns)
                                   + session LSTM + explanations                                       │
                                                                                                       ▼
dashboard ◀── WebSocket ◀── reporter ◀── verifier ◀── responder ◀── approval ‖ ◀── planner ◀── risk assessor ◀── investigator
                                            │  retry / fallback         ▲  (LLM / playbook)                       │
                                            └──── MCP tools ────────────┴──────────────── ip_history, ip_reputation ┘
```

## Results on CSIC 2010

Held-out split (normal requests from a different file than training), 43,520 requests. Full
tables in [docs/evaluation.md](docs/evaluation.md), reproduced by `python -m microsoc.detection.lstm.evaluate`.

| Detector | Precision | Recall | F1 | False-positive rate |
|---|---:|---:|---:|---:|
| Rules only | 99.7% | 9.6% | 17.6% | 0.0% |
| TF-IDF + Logistic Regression | 93.1% | 95.8% | 94.4% | 1.5% |
| BiLSTM | 94.9% | 96.0% | 95.5% | 1.1% |
| **Hybrid (rules + BiLSTM)** | **98.0%** | 94.3% | **96.1%** | **0.4%** |

On 2,000 obfuscated SQLi/XSS payloads (mixed case, `/**/` instead of spaces) the rules catch
71.8% and the hybrid 100%. The training data also includes plain page loads (`/`, `/cart`,
static files), so normal browsing on a site the model has never seen does not raise alerts.

The session LSTM catches low-and-slow brute force (one try every 4-12 s) that the fixed
10-per-minute rule misses (simulated sessions; see the evaluation doc).

## How it works

| Stage | Where | What it does |
|---|---|---|
| Ingest | `microsoc/parser.py`, `microsoc/api/pipeline.py` | Tails `logs/access.log` (JSON lines or Combined Log Format) into `Event`s |
| Rules | `microsoc/detection/rules.py` | OWASP CRS-style signatures (SQLi, XSS, traversal) + per-IP windows (brute force, scan, flood) |
| Payload LSTM | `microsoc/detection/lstm/` | Char-level BiLSTM + attention over the request → normal / sqli / xss / abnormal. Trained on CSIC 2010 + synthetic shop traffic |
| Session LSTM | `microsoc/detection/sequence/` | LSTM over each IP's last 20 requests → normal / brute force / scan / flood |
| Fusion | `microsoc/detection/hybrid.py` | Combines rule and model confidence; model-only hits catch obfuscated payloads |
| Explanations | `microsoc/detection/explain.py` | Highlighted payload spans (rule regex + model attention), weighted factors, one-line summary |
| Adaptive learning | `microsoc/adaptive.py` | Analyst verdicts re-weight rules, route noisy IPs to humans, queue payloads for retraining |
| Correlation | `microsoc/correlation.py` | NetworkX IP ↔ endpoint graph; distributed, multi-vector and same-subnet campaigns |
| Agents | `microsoc/agent/graph.py` | LangGraph team: investigator → risk assessor → planner → approval ‖ → responder → verifier → reporter |
| MCP tools | `microsoc/mcp_server.py` | `block_ip`, `unblock_ip`, `rate_limit`, `remove_rate_limit`, `send_alert`, `check_ip_status`, `ip_reputation`, `ip_history`, `get_incident`, `create_incident_report` |
| Copilot | `microsoc/copilot.py` | Plain-English questions answered from MicroSOC data (LLM function calling, offline fallback) |
| API | `microsoc/api/app.py` | REST + WebSocket for the dashboard |
| Dashboard | `dashboard/` | React + Tailwind + shadcn/ui: light and dark mode, React Flow response pipeline, Recharts graphs, react-force-graph, Leaflet |
| Demo app | `demo_app/app.py` | Shop app that produces logs and enforces the simulated firewall (403 / 429) |

### The six Rogue Protocols

| Protocol | How MicroSOC does it |
|---|---|
| Multi-agent collaboration | Six specialised agents share findings through the LangGraph state; each writes a note to the audit trail, shown as the agents' conversation |
| Threat correlation | Correlator links incidents into campaigns; campaign membership raises risk and re-runs the agents |
| Adaptive intelligence | Rule weights `(tp+4)/(tp+fp+4)` from analyst verdicts, human review for repeat false-positive IPs, `train --feedback` retrains on labelled payloads |
| Explainable security | Every detection carries highlighted spans, weighted factors and a summary; the risk score is itemised |
| Autonomous verification | Verifier checks firewall state and probes the demo app as the blocked IP; retries once, then falls back to a 1 req/min rate limit |
| Resilience and recovery | Tool timeouts, retries with backoff and a circuit breaker; LLM timeout with a second model and the playbook as fallbacks; uncertain cases go to a human; runs resume after a restart (`recover()`); false positives roll back via MCP |

**Human-in-the-loop:** `block_ip` always pauses the agents with LangGraph `interrupt()`, and
for uncertain incidents every containment action does. State is checkpointed in SQLite, so a
pending approval survives a backend restart.

**Planner:** with `MICROSOC_GCP_PROJECT` set, Gemini on Vertex AI (Gemini 3.8 Flash, then 3.5
Flash-Lite) writes the summary, reasoning and action plan as structured output. With `GROQ_API_KEY`
set, Llama 3.3 70B and 3.1 8B on Groq are tried next. The plan is validated in code (allow-listed
tools, only the incident's own IP, bounded arguments). If nothing is configured or every call fails,
a deterministic playbook is used. The copilot uses the same models.

All actions are **simulated**. They only change MicroSOC's own firewall tables.

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate                       # Linux/macOS: source .venv/bin/activate
pip install torch --index-url https://download.pytorch.org/whl/cpu
pip install -r requirements.txt

cd dashboard && npm install && npm run build && cd ..
```

Trained weights ship in `models/` (`payload_lstm.pt`, `session_lstm.pt`). To retrain:

```bash
python -m microsoc.detection.lstm.train --data csic+synth      # needs CSIC 2010, see below
python -m microsoc.detection.sequence.train                    # session model (simulated sessions)
python -m microsoc.detection.lstm.evaluate                     # writes docs/evaluation.md
python -m microsoc.detection.lstm.train --data csic+synth --feedback   # include analyst-labelled payloads
```

Optional environment variables (put them in `.env` and start the backend with `--env-file .env`):

| Variable | Default | Purpose |
|---|---|---|
| `MICROSOC_GCP_PROJECT` | unset | Google Cloud project with Vertex AI enabled: Gemini planner and copilot (run `gcloud auth application-default login` once) |
| `GROQ_API_KEY` | unset | Llama on Groq for the planner and copilot, tried after Gemini |
| `ABUSEIPDB_API_KEY` | unset | Live IP reputation for public IPs |
| `MICROSOC_INTEL_FILE` | unset | Extra local threat intel: lines of `ip-or-cidr,score,description` |
| `MICROSOC_GEOLITE_DB` | `data/GeoLite2-City.mmdb` | MaxMind GeoLite2 City file for the threat map (free MaxMind account); ip-api.com is used without it |
| `MICROSOC_DB` | `data/microsoc.db` | Main SQLite database |
| `MICROSOC_ACCESS_LOG` | `logs/access.log` | Log file the backend tails and the demo app writes |
| `MICROSOC_PROTECTED_IPS` | `127.0.0.1,::1` | IPs the tools refuse to block |
| `MICROSOC_DEMO_APP_URL` | `http://127.0.0.1:5000` | Where the verifier sends live block probes |
| `DEMO_APP_PORT` | `5000` | Demo app port |
| `TELEGRAM_BOT_TOKEN` | unset | Telegram bot for approvals (with `TELEGRAM_CHAT_ID`) |

### CSIC 2010 dataset

Put `normalTrafficTraining.txt`, `normalTrafficTest.txt` and `anomalousTrafficTest.txt`
in `data/raw/csic2010/`, then run the training commands above.

## Run

```bash
python -m demo_app.app                          # terminal 1: demo app on :5000
uvicorn microsoc.api.app:app --port 8000 --env-file .env   # terminal 2: backend + dashboard on :8000 (drop --env-file if you have no .env)
```

Open http://127.0.0.1:8000. Send traffic to http://127.0.0.1:5000 with an
`X-Forwarded-For` header to simulate different source IPs, for example:

```bash
curl -H "X-Forwarded-For: 203.0.113.66" "http://127.0.0.1:5000/products?id=1'%20UNION%20SELECT%20username,password%20FROM%20users--"
```

For dashboard development, run `npm run dev` in `dashboard/` (it proxies `/api` and `/ws` to :8000).

Run `python -m microsoc.mcp_server` to expose the tools over stdio to any MCP client.

## Adding features (plugins)

Optional features live in their own files and are picked up automatically:

* **Backend:** a module in `microsoc/plugins/` can define `router` (mounted under `/api`),
  `async setup(ctx)`, `async on_message(kind, data)` (every live update) and `shutdown(ctx)`.
  See `microsoc/plugin_api.py`.
* **Demo app:** a module in `demo_app/plugins/` that defines a Flask blueprint `bp`.
* **Dashboard:** a file in `dashboard/src/features/` that exports
  `feature = { id, tab: 'Name', Component }` (own tab) or `{ id, slot: 'incident', Component }`
  (inside the incident panel).

## Extra features (plugins)

| Feature | Files | What it does |
|---|---|---|
| Attack simulator | `microsoc/plugins/simulator.py`, `features/AttackSimulator.jsx` | One-click scenarios (SQLi, XSS, brute force, low-and-slow, scan, distributed campaign) sent to the demo app |
| Timeline replay | `features/TimelineReplay.jsx` | Plays back an incident's audit trail step by step |
| Threat map | `microsoc/plugins/geoip.py`, `features/ThreatMap.jsx` | Attacker locations on a Leaflet map (MaxMind GeoLite2 if present, else ip-api.com; fixed demo cities for test ranges) |
| Honeypot | `demo_app/plugins/honeypot.py`, `microsoc/plugins/honeypot.py`, `features/HoneypotPanel.jsx` | Fake `/admin`, `/wp-login.php`, `/phpmyadmin`, `/.env`, `/backup.zip`; rule HP-001 flags anyone who touches them; attacker profiles |
| Telegram approvals | `microsoc/plugins/telegram.py` | Approve / reject blocks from a phone (`TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID`) |
| MITRE ATT&CK | `microsoc/plugins/mitre.py`, `features/MitreAttack.jsx` | Technique badges on every incident and a coverage matrix tab |
| PDF reports | `microsoc/plugins/report_pdf.py`, `features/Reports.jsx` | Incident reports following NIST SP 800-61 (`GET /api/reports/{id}.pdf`) |

## Docker

```bash
docker compose up --build
```

Dashboard on http://localhost:8000, demo shop on http://localhost:5000. Both containers share
the database and access log through volumes. Put optional keys in `.env` first.

## Tests

```bash
pytest
```

## Status

- [x] Hybrid detection: rule engine + payload BiLSTM + session LSTM with score fusion
- [x] Attack classification: SQLi, XSS, brute force, abnormal (scan / traversal / flood)
- [x] Agentic response system: alerts, simulated IP blocking, rate limiting
- [x] MCP integration: tool server used by the agents
- [x] Human-in-the-loop approval with agent reasoning
- [x] Live dashboard
- [x] Incident logging, action verification and audit trail
- [x] Trained and evaluated on CSIC 2010 against a TF-IDF baseline
- [x] All six Rogue Protocols
- [x] SOC Copilot
- [x] Extra features as plugins: attack simulator, threat map, timeline replay, Telegram approvals, honeypot, MITRE ATT&CK mapping, PDF reports
- [x] Docker
