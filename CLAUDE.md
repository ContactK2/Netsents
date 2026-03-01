# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## Project

**NetSentinel** — Agentic Network Intrusion Detection System. Classifies network flows with an ML ensemble, then triggers a LangGraph agent that enriches detections with IP reputation data, historical context, and an LLM-written incident report.

## Commands

### Docker (primary workflow)

```bash
# Start all services (postgres, backend, frontend)
docker compose up --build

# Train the ML model (requires CICIDS2017 CSVs in data/cicids2017/)
docker compose run --rm backend python -m ml.train --data /data/cicids2017/ --output /data/models/

# Run backend only
docker compose up backend

# View backend logs
docker compose logs -f backend
```

### Backend (local dev without Docker)

```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

### Frontend (local dev without Docker)

```bash
cd frontend
npm install
npm run dev        # http://localhost:3000
npm run build
npm run lint
```

### Training the model

```bash
# Place Friday CSV files from CICIDS2017 dataset into data/cicids2017/
# Then run:
python -m ml.train --data ./data/cicids2017/ --output ./data/models/
# Output: data/models/ensemble_model.joblib
```

## Architecture

### Data flow

```
Live traffic (Scapy) → FlowTracker → FlowEvent → flow_queue (asyncio.Queue)
                                                        ↓
                                              _flow_processor (background task)
                                                        ↓
                                              EnsembleModel.predict()
                                                        ↓
                                              TrafficLog (PostgreSQL)
                                                        ↓ (if attack/anomaly)
                                              run_agent() → LangGraph
                                                        ↓
                                              Incident (PostgreSQL)
                                                        ↓
                                              SSE broadcast → frontend
```

### Backend modules

| Module | Role |
|--------|------|
| `main.py` | FastAPI app, SSE broadcaster, `_flow_processor` background task, all routes |
| `ml/features.py` | Canonical 72-column feature list, column normalisation from CICIDS2017 raw names |
| `ml/model.py` | `EnsembleModel` singleton — RF + IsolationForest; `get_model()` accessor |
| `ml/train.py` | CLI to train on CICIDS2017 CSVs; saves `ensemble_model.joblib` bundle |
| `agent/agent.py` | LangGraph `StateGraph` — 4 nodes: classify → lookup_reputation → search_history → write_report |
| `agent/tools.py` | LangChain `@tool` definitions for each agent step |
| `ingest/capture.py` | Scapy sniff thread + `FlowTracker` → `FlowEvent` → `flow_queue` |
| `db/models.py` | SQLAlchemy async models: `TrafficLog`, `Incident`; `init_db()`, `get_db()` |

### Agent graph (LangGraph)

`START → classify → lookup_reputation → search_history → write_report → END`

`AgentState` TypedDict accumulates results across nodes. `run_agent()` is the synchronous entry point called from `asyncio.to_thread()` inside `_flow_processor`.

### ML ensemble

- **RandomForestClassifier** — supervised multi-class on 72 CICIDS2017 features, `class_weight="balanced"`, 200 trees
- **IsolationForest** — trained on BENIGN-only flows, `contamination=0.05`; `anomaly_score < -0.1` flags zero-day anomalies
- Saved bundle keys: `rf`, `iso`, `scaler`, `label_encoder`, `feature_columns`, `macro_f1`

### Frontend components

| Component | Role |
|-----------|------|
| `TrafficFeed.tsx` | SSE consumer (`EventSource /stream`), scrolling table, filter tabs |
| `ThreatBadge.tsx` | Color-coded label badge; `SeverityBadge` for incident severity |
| `IncidentCard.tsx` | Collapsible card with inline markdown report via `react-markdown` |
| `app/page.tsx` | Dashboard — stats bar + TrafficFeed + recent incidents grid |
| `app/incidents/page.tsx` | Paginated incident log with severity filter |
| `app/incidents/[id]/page.tsx` | Server-rendered full incident report detail page |

## Environment variables

All in `.env` at the repo root (see `.env.example`):

- `GROQ_API_KEY` — Groq API key for `llama-3.3-70b-versatile`
- `ABUSEIPDB_API_KEY` — optional; gracefully mocked when absent
- `DATABASE_URL` — postgres connection (overridden by Docker Compose)
- `MODEL_PATH` — path to `ensemble_model.joblib` (default `/data/models/ensemble_model.joblib`)
- `SLACK_WEBHOOK_URL` — optional alerting

## Key design decisions

- **flow_queue** is an `asyncio.Queue` shared between the Scapy capture thread (thread-safe `put_nowait` via `run_coroutine_threadsafe`) and the asyncio event loop's `_flow_processor` coroutine.
- **Agent runs in a thread** (`asyncio.to_thread`) because LangGraph/LangChain are synchronous; the asyncio loop is not blocked.
- **SSE** uses `_sse_subscribers`, a list of per-client `asyncio.Queue`s; `_broadcast()` fans out to all connected clients.
- **Model is a singleton** (`get_model()`) loaded at startup; the `_placeholder()` fallback allows the backend to start before a model file exists.
- The `search_past_incidents` tool runs the async DB query in a `ThreadPoolExecutor` with `asyncio.run()` because LangChain tools are synchronous.

## CICIDS2017 dataset

Download from the Canadian Institute for Cybersecurity. Place Friday CSV files in `data/cicids2017/`. The label column is `" Label"` (note leading space). `BENIGN` is normal traffic; all other values are attack classes.
