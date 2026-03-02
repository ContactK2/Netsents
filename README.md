# NetSentinel

**Agentic Network Intrusion Detection System**

NetSentinel monitors live network traffic, classifies flows using a machine learning ensemble, and automatically investigates suspicious activity with an AI agent that enriches detections with IP reputation data, historical context, and a written incident report.

---

## Summary

NetSentinel combines classical ML (Random Forest + Isolation Forest trained on CICIDS2017) with a LangGraph agent powered by Groq's `llama-3.3-70b-versatile`. When a network flow is flagged as an attack or anomaly, the agent automatically looks up the source IP's reputation, cross-references past incidents, and writes a structured incident report — all streamed live to a Next.js dashboard via Server-Sent Events.

---

## Features

- **Live traffic capture** via Scapy with per-flow feature extraction
- **ML ensemble** — Random Forest (supervised, 72 features) + Isolation Forest (zero-day anomaly detection)
- **Agentic investigation** — LangGraph pipeline: classify → IP reputation → history lookup → incident report
- **Real-time dashboard** — SSE-powered feed with threat badges, severity indicators, and collapsible incident cards
- **Paginated incident log** with full markdown report rendering
- **Optional alerting** via Slack webhook

---

## Architecture

```
Live traffic (Scapy) → FlowTracker → flow_queue (asyncio)
                                           ↓
                                  EnsembleModel.predict()
                                           ↓
                                    TrafficLog (PostgreSQL)
                                           ↓  (if attack/anomaly)
                                  LangGraph Agent
                                    ├── classify
                                    ├── lookup_reputation (AbuseIPDB)
                                    ├── search_history (PostgreSQL)
                                    └── write_report (Groq LLM)
                                           ↓
                                    Incident (PostgreSQL)
                                           ↓
                                  SSE broadcast → Next.js dashboard
```

---

## Stack

| Layer | Technology |
|---|---|
| Backend | Python 3.11, FastAPI, SQLAlchemy async |
| ML | scikit-learn (RandomForest + IsolationForest) |
| Agent | LangGraph, LangChain, Groq (`llama-3.3-70b-versatile`) |
| Database | PostgreSQL 16 |
| Frontend | Next.js 14, React 18, Tailwind CSS |
| Infra | Docker Compose |

---

## Quickstart

### Prerequisites
- Docker & Docker Compose
- A [Groq API key](https://console.groq.com) (free tier works)
- Optional: [AbuseIPDB API key](https://www.abuseipdb.com/api) for IP reputation lookups

### 1. Configure environment

```bash
cp .env.example .env
# Fill in GROQ_API_KEY (required) and optionally ABUSEIPDB_API_KEY
```

### 2. Start all services

```bash
docker compose up --build
```

- Frontend: http://localhost:3000
- Backend API: http://localhost:8000
- API docs: http://localhost:8000/docs

### 3. Train the ML model (optional)

Place CICIDS2017 CSV files in `data/cicids2017/`, then:

```bash
docker compose run --rm backend python -m ml.train --data /data/cicids2017/ --output /data/models/
```

The backend starts with a placeholder model if no trained model is found.

### 4. Simulate traffic (no Scapy required)

```bash
curl -X POST "http://localhost:8000/simulate?count=20&attack_ratio=0.3"
```

---

## Project Structure

```
├── backend/
│   ├── main.py              # FastAPI app, SSE broadcaster, flow processor
│   ├── agent/
│   │   ├── agent.py         # LangGraph StateGraph definition
│   │   └── tools.py         # LangChain tool definitions
│   ├── ml/
│   │   ├── features.py      # 72-column feature list + normalisation
│   │   ├── model.py         # EnsembleModel singleton
│   │   └── train.py         # CLI training script
│   ├── ingest/
│   │   └── capture.py       # Scapy sniff thread + FlowTracker
│   ├── db/
│   │   └── models.py        # TrafficLog + Incident ORM models
│   └── alerting.py          # Optional Slack webhook
├── frontend/
│   ├── app/
│   │   ├── page.tsx                    # Main dashboard
│   │   ├── incidents/page.tsx          # Paginated incident log
│   │   └── incidents/[id]/page.tsx     # Full incident report
│   └── components/
│       ├── TrafficFeed.tsx             # SSE consumer + scrolling table
│       ├── IncidentCard.tsx            # Collapsible incident card
│       └── ThreatBadge.tsx             # Color-coded threat/severity labels
├── data/
│   ├── cicids2017/          # Place training CSVs here (gitignored)
│   └── models/              # Trained model output (gitignored)
├── docker-compose.yml
└── .env.example
```

---

## Environment Variables

| Variable | Required | Description |
|---|---|---|
| `GROQ_API_KEY` | Yes | Groq API key for the LLM agent |
| `ABUSEIPDB_API_KEY` | No | IP reputation lookups (mocked if absent) |
| `DATABASE_URL` | Yes | PostgreSQL connection string |
| `MODEL_PATH` | No | Path to `ensemble_model.joblib` |
| `SLACK_WEBHOOK_URL` | No | Slack alerting webhook |

---

## Dataset

The ML model is trained on the [CICIDS2017 dataset](https://www.unb.ca/cic/datasets/ids-2017.html) from the Canadian Institute for Cybersecurity. Download the CSV files and place them in `data/cicids2017/` before training.
