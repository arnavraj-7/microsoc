# MicroSOC

**Agentic AI-Powered Security Operations Center**: SYNAPSE, 2nd & 3rd Years – PS 04.

MicroSOC turns raw web and network logs into actionable security intelligence. A hybrid
detector (rule engine + LSTM) flags attacks, AI agents investigate and plan responses,
a human approves critical actions, and every action is verified and written to an audit trail.

```
Log sources → Parser → Hybrid detector (rules + BiLSTM) → Correlation → Agents (LangGraph)
                                                                           ↓
Dashboard ← SQLite audit log ← Verifier ← MCP tool server ← Human approval
```

## Project layout

| Path | What it is |
|---|---|
| `microsoc/events.py` | Normalised `Event` model shared by every stage |
| `microsoc/parser.py` | Parses Combined Log Format access logs into events |
| `microsoc/detection/` | Rule engine (and later the LSTM detector + score fusion) |
| `demo_app/` | Local demo web app that writes access logs for MicroSOC to watch |
| `simulator/` | Attack simulator that sends test attacks to the local demo app |
| `tests/` | Pytest suite |

## Setup

```bash
python -m venv .venv
.venv\Scripts\activate          # Windows  (source .venv/bin/activate on Linux/macOS)
pip install -r requirements.txt
pytest
```

## Status

- [ ] Event model and log parser
- [ ] Rule engine: SQLi, XSS, path traversal, brute force, scanning
- [ ] Demo target app + attack simulator
- [ ] BiLSTM detector (CSIC 2010 / CICIDS2017) and score fusion
- [ ] Correlation engine
- [ ] MCP tool server (simulated firewall, rate limiter, alerts)
- [ ] LangGraph agents + human-in-the-loop
- [ ] Verifier and audit trail
- [ ] React dashboard

> All response actions (IP blocking, rate limiting) are **simulated**. The attack simulator only
> targets the local demo app.
