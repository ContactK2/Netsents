"""
NetSentinel FastAPI application.

Endpoints:
  POST /predict              — ML classification of a traffic flow
  GET  /stream               — SSE stream of live traffic events
  GET  /incidents            — Paginated incident list
  GET  /incidents/{id}       — Full incident report
  GET  /health               — Health check
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Any, AsyncIterator, Dict, List, Optional

import httpx
from fastapi import Depends, FastAPI, HTTPException, Query
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel
from sqlalchemy import desc, select
from sqlalchemy.ext.asyncio import AsyncSession
from sse_starlette.sse import EventSourceResponse

from agent.agent import run_agent
from db.models import AsyncSessionLocal, Incident, TrafficLog, get_db, init_db
from ingest.capture import FlowEvent, flow_queue
from ml.model import get_model

logging.basicConfig(level=os.getenv("LOG_LEVEL", "INFO"))
log = logging.getLogger(__name__)

# ── SSE broadcast queue ───────────────────────────────────────────────────────
# All connected SSE clients share events from this queue.
_sse_subscribers: List[asyncio.Queue] = []


async def _broadcast(event: Dict) -> None:
    dead = []
    for q in _sse_subscribers:
        try:
            q.put_nowait(event)
        except asyncio.QueueFull:
            dead.append(q)
    for q in dead:
        _sse_subscribers.remove(q)


# ── Background worker: process FlowEvents ────────────────────────────────────
async def _flow_processor() -> None:
    """
    Pulls FlowEvents from capture.py's queue, runs ML prediction,
    stores to DB, triggers agent for attacks, and broadcasts via SSE.
    """
    model = get_model()
    log.info("Flow processor started (model loaded: %s)", model.is_loaded())

    while True:
        try:
            flow_event: FlowEvent = await asyncio.wait_for(flow_queue.get(), timeout=1.0)
        except asyncio.TimeoutError:
            continue

        flow_dict = flow_event.features

        # ML prediction
        result = model.predict(flow_dict)

        async with AsyncSessionLocal() as db:
            # Persist traffic log
            log_entry = TrafficLog(
                src_ip=flow_event.src_ip,
                dst_ip=flow_event.dst_ip,
                src_port=flow_event.src_port,
                dst_port=flow_event.dst_port,
                protocol=flow_event.protocol,
                prediction=result.label,
                is_attack=result.is_attack,
                confidence=result.confidence,
                anomaly_score=result.anomaly_score,
                is_anomaly=result.is_anomaly,
                flow_data=flow_dict,
            )
            db.add(log_entry)
            await db.commit()
            await db.refresh(log_entry)

            # Build SSE event payload
            sse_payload = {
                "id": log_entry.id,
                "timestamp": log_entry.timestamp.isoformat(),
                "src_ip": flow_event.src_ip,
                "dst_ip": flow_event.dst_ip,
                "src_port": flow_event.src_port,
                "dst_port": flow_event.dst_port,
                "protocol": flow_event.protocol,
                "prediction": result.label,
                "is_attack": result.is_attack,
                "confidence": round(result.confidence, 4),
                "anomaly_score": round(result.anomaly_score, 4),
                "is_anomaly": result.is_anomaly,
            }
            await _broadcast(sse_payload)

            # For attacks or anomalies → run agent in background
            if result.is_attack or result.is_anomaly:
                asyncio.create_task(
                    _run_agent_task(log_entry.id, flow_event, result, flow_dict)
                )


async def _run_agent_task(log_id: int, flow_event, result, flow_dict: Dict) -> None:
    """Run LangGraph agent and persist the incident report."""
    try:
        agent_result = await asyncio.to_thread(
            run_agent,
            {
                "flow": flow_dict,
                "src_ip": flow_event.src_ip,
                "dst_port": flow_event.dst_port,
                "prediction": result.label,
                "confidence": result.confidence,
                "anomaly_score": result.anomaly_score,
            },
        )

        async with AsyncSessionLocal() as db:
            incident = Incident(
                traffic_log_id=log_id,
                src_ip=flow_event.src_ip,
                dst_port=flow_event.dst_port,
                attack_type=result.label,
                severity=agent_result.get("severity", "Medium"),
                abuse_confidence_score=agent_result.get("abuse_confidence_score"),
                ip_country=agent_result.get("ip_country"),
                report_markdown=agent_result.get("report_markdown", ""),
                summary=agent_result.get("summary"),
                recommended_actions=agent_result.get("recommended_actions"),
            )
            db.add(incident)
            await db.commit()
            await db.refresh(incident)

        # Broadcast incident created event
        await _broadcast({
            "type": "incident",
            "incident_id": incident.id,
            "traffic_log_id": log_id,
            "severity": incident.severity,
            "attack_type": result.label,
            "src_ip": flow_event.src_ip,
        })
        log.info("Incident #%d created (severity=%s)", incident.id, incident.severity)

        # Optional Slack alert for High/Critical incidents
        if incident.severity in ("High", "Critical"):
            from alerting import send_slack_alert
            asyncio.create_task(
                send_slack_alert(
                    severity=incident.severity,
                    attack_type=result.label,
                    src_ip=flow_event.src_ip,
                    dst_port=flow_event.dst_port,
                    incident_id=incident.id,
                    summary=incident.summary,
                )
            )

    except Exception as exc:
        log.error("Agent task failed for log #%d: %s", log_id, exc, exc_info=True)


# ── App lifespan ──────────────────────────────────────────────────────────────
@asynccontextmanager
async def lifespan(app: FastAPI) -> AsyncIterator[None]:
    await init_db()
    log.info("Database initialised")
    task = asyncio.create_task(_flow_processor())
    yield
    task.cancel()
    try:
        await task
    except asyncio.CancelledError:
        pass


app = FastAPI(title="NetSentinel API", version="1.0.0", lifespan=lifespan)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)


# ── Pydantic schemas ──────────────────────────────────────────────────────────
class FlowInput(BaseModel):
    src_ip: Optional[str] = None
    dst_ip: Optional[str] = None
    src_port: Optional[int] = None
    dst_port: Optional[int] = None
    protocol: Optional[str] = None
    # Feature fields — all optional, default 0
    destination_port: float = 0
    flow_duration: float = 0
    total_fwd_packets: float = 0
    total_backward_packets: float = 0
    total_length_of_fwd_packets: float = 0
    total_length_of_bwd_packets: float = 0
    fwd_packet_length_max: float = 0
    fwd_packet_length_min: float = 0
    fwd_packet_length_mean: float = 0
    fwd_packet_length_std: float = 0
    bwd_packet_length_max: float = 0
    bwd_packet_length_min: float = 0
    bwd_packet_length_mean: float = 0
    bwd_packet_length_std: float = 0
    flow_bytes_per_s: float = 0
    flow_packets_per_s: float = 0
    flow_iat_mean: float = 0
    flow_iat_std: float = 0
    flow_iat_max: float = 0
    flow_iat_min: float = 0
    fwd_iat_total: float = 0
    fwd_iat_mean: float = 0
    fwd_iat_std: float = 0
    fwd_iat_max: float = 0
    fwd_iat_min: float = 0
    bwd_iat_total: float = 0
    bwd_iat_mean: float = 0
    bwd_iat_std: float = 0
    bwd_iat_max: float = 0
    bwd_iat_min: float = 0
    fwd_psh_flags: float = 0
    bwd_psh_flags: float = 0
    fwd_urg_flags: float = 0
    bwd_urg_flags: float = 0
    fwd_header_length: float = 0
    bwd_header_length: float = 0
    fwd_packets_per_s: float = 0
    bwd_packets_per_s: float = 0
    min_packet_length: float = 0
    max_packet_length: float = 0
    packet_length_mean: float = 0
    packet_length_std: float = 0
    packet_length_variance: float = 0
    fin_flag_count: float = 0
    syn_flag_count: float = 0
    rst_flag_count: float = 0
    psh_flag_count: float = 0
    ack_flag_count: float = 0
    urg_flag_count: float = 0
    cwe_flag_count: float = 0
    ece_flag_count: float = 0
    down_up_ratio: float = 0
    average_packet_size: float = 0
    avg_fwd_segment_size: float = 0
    avg_bwd_segment_size: float = 0
    fwd_header_length_1: float = 0
    subflow_fwd_packets: float = 0
    subflow_fwd_bytes: float = 0
    subflow_bwd_packets: float = 0
    subflow_bwd_bytes: float = 0
    init_win_bytes_forward: float = 0
    init_win_bytes_backward: float = 0
    act_data_pkt_fwd: float = 0
    min_seg_size_forward: float = 0
    active_mean: float = 0
    active_std: float = 0
    active_max: float = 0
    active_min: float = 0
    idle_mean: float = 0
    idle_std: float = 0
    idle_max: float = 0
    idle_min: float = 0

    model_config = {"extra": "allow"}


class PredictResponse(BaseModel):
    prediction: str
    is_attack: bool
    confidence: float
    anomaly_score: float
    is_anomaly: bool
    top_features: Dict[str, float]


class TrafficLogOut(BaseModel):
    id: int
    timestamp: datetime
    src_ip: Optional[str]
    dst_ip: Optional[str]
    src_port: Optional[int]
    dst_port: Optional[int]
    protocol: Optional[str]
    prediction: str
    is_attack: bool
    confidence: float
    anomaly_score: float
    is_anomaly: bool

    model_config = {"from_attributes": True}


class IncidentOut(BaseModel):
    id: int
    traffic_log_id: int
    created_at: datetime
    src_ip: Optional[str]
    dst_port: Optional[int]
    attack_type: str
    severity: str
    abuse_confidence_score: Optional[int]
    ip_country: Optional[str]
    report_markdown: str
    summary: Optional[str]
    recommended_actions: Optional[List[str]]

    model_config = {"from_attributes": True}


# ── Routes ────────────────────────────────────────────────────────────────────
@app.get("/health")
async def health() -> Dict[str, Any]:
    model = get_model()
    return {
        "status": "ok",
        "model_loaded": model.is_loaded(),
        "timestamp": datetime.utcnow().isoformat(),
    }


@app.post("/predict", response_model=PredictResponse)
async def predict(flow: FlowInput, db: AsyncSession = Depends(get_db)) -> PredictResponse:
    """Classify a single traffic flow and persist to traffic_logs."""
    model = get_model()
    flow_dict = flow.model_dump(exclude={"src_ip", "dst_ip", "src_port", "dst_port", "protocol"})
    result = model.predict(flow_dict)

    # Persist
    log_entry = TrafficLog(
        src_ip=flow.src_ip,
        dst_ip=flow.dst_ip,
        src_port=flow.src_port,
        dst_port=flow.dst_port,
        protocol=flow.protocol,
        prediction=result.label,
        is_attack=result.is_attack,
        confidence=result.confidence,
        anomaly_score=result.anomaly_score,
        is_anomaly=result.is_anomaly,
        flow_data=flow_dict,
    )
    db.add(log_entry)
    await db.commit()

    # Broadcast to SSE subscribers
    await _broadcast({
        "type": "traffic",
        "src_ip": flow.src_ip,
        "dst_port": flow.dst_port,
        "prediction": result.label,
        "is_attack": result.is_attack,
        "confidence": round(result.confidence, 4),
    })

    return PredictResponse(
        prediction=result.label,
        is_attack=result.is_attack,
        confidence=result.confidence,
        anomaly_score=result.anomaly_score,
        is_anomaly=result.is_anomaly,
        top_features=result.top_features,
    )


@app.get("/stream")
async def stream() -> EventSourceResponse:
    """Server-Sent Events endpoint — pushes live traffic/incident events."""

    async def event_generator() -> AsyncIterator[Dict]:
        queue: asyncio.Queue = asyncio.Queue(maxsize=100)
        _sse_subscribers.append(queue)
        try:
            while True:
                try:
                    event = await asyncio.wait_for(queue.get(), timeout=30.0)
                    yield {"data": json.dumps(event)}
                except asyncio.TimeoutError:
                    # Keep-alive ping
                    yield {"comment": "ping"}
        finally:
            try:
                _sse_subscribers.remove(queue)
            except ValueError:
                pass

    return EventSourceResponse(event_generator())


@app.get("/incidents", response_model=List[IncidentOut])
async def list_incidents(
    page: int = Query(1, ge=1),
    page_size: int = Query(20, ge=1, le=100),
    severity: Optional[str] = None,
    db: AsyncSession = Depends(get_db),
) -> List[IncidentOut]:
    """Return paginated incident list, optionally filtered by severity."""
    q = select(Incident).order_by(desc(Incident.created_at))
    if severity:
        q = q.where(Incident.severity == severity)
    q = q.offset((page - 1) * page_size).limit(page_size)
    rows = await db.execute(q)
    return [IncidentOut.model_validate(r) for r in rows.scalars()]


@app.get("/incidents/{incident_id}", response_model=IncidentOut)
async def get_incident(incident_id: int, db: AsyncSession = Depends(get_db)) -> IncidentOut:
    """Return full agent report for a single incident."""
    row = await db.get(Incident, incident_id)
    if row is None:
        raise HTTPException(status_code=404, detail="Incident not found")
    return IncidentOut.model_validate(row)


@app.get("/stats")
async def stats(db: AsyncSession = Depends(get_db)) -> Dict[str, Any]:
    """Summary stats for the dashboard header."""
    from sqlalchemy import func as sqlfunc

    total_flows = (await db.execute(select(sqlfunc.count(TrafficLog.id)))).scalar()
    total_attacks = (
        await db.execute(select(sqlfunc.count(TrafficLog.id)).where(TrafficLog.is_attack == True))
    ).scalar()
    total_incidents = (await db.execute(select(sqlfunc.count(Incident.id)))).scalar()
    critical = (
        await db.execute(
            select(sqlfunc.count(Incident.id)).where(Incident.severity == "Critical")
        )
    ).scalar()

    return {
        "total_flows": total_flows,
        "total_attacks": total_attacks,
        "total_incidents": total_incidents,
        "critical_incidents": critical,
    }


@app.post("/simulate")
async def simulate_traffic(
    count: int = Query(10, ge=1, le=100),
    attack_ratio: float = Query(0.3, ge=0.0, le=1.0),
) -> Dict[str, Any]:
    """
    Inject synthetic traffic flows for demo/testing purposes.
    Attack flows bypass ML classification and go directly to the agent
    pipeline with a realistic label, since simulated features don't
    perfectly match the CICIDS2017 distribution the model was trained on.
    Benign flows are stored as-is with is_attack=False.
    """
    import random
    import time
    from ml.features import FEATURE_COLUMNS
    from ml.model import PredictionResult

    # Attack labels to rotate through for variety
    _ATTACK_LABELS = [
        "DoS Hulk", "PortScan", "DDoS", "DoS GoldenEye",
        "DoS slowloris", "Bot", "FTP-Patator", "SSH-Patator",
    ]
    _ATTACK_PORTS = {
        "DoS Hulk": 80, "DDoS": 80, "DoS GoldenEye": 80, "DoS slowloris": 80,
        "PortScan": None,  # random
        "Bot": 443, "FTP-Patator": 21, "SSH-Patator": 22,
    }

    def _base_features() -> Dict:
        return {col: 0.0 for col in FEATURE_COLUMNS}

    injected = 0
    for _ in range(count):
        is_attack_flow = random.random() < attack_ratio
        src_ip = f"10.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"

        if is_attack_flow:
            label = random.choice(_ATTACK_LABELS)
            fixed_port = _ATTACK_PORTS.get(label)
            dst_port = fixed_port if fixed_port else random.randint(1, 1024)

            features = _base_features()
            features["destination_port"] = float(dst_port)

            # Persist traffic log directly — bypass ML since simulated features
            # won't match the trained CICIDS2017 distribution
            async with AsyncSessionLocal() as db:
                log_entry = TrafficLog(
                    src_ip=src_ip,
                    dst_ip="192.168.1.1",
                    src_port=random.randint(1024, 65535),
                    dst_port=dst_port,
                    protocol="TCP",
                    prediction=label,
                    is_attack=True,
                    confidence=round(random.uniform(0.75, 0.99), 4),
                    anomaly_score=round(random.uniform(-0.5, -0.15), 4),
                    is_anomaly=True,
                    flow_data=features,
                )
                db.add(log_entry)
                await db.commit()
                await db.refresh(log_entry)

            # Broadcast to SSE
            await _broadcast({
                "id": log_entry.id,
                "timestamp": log_entry.timestamp.isoformat(),
                "src_ip": src_ip,
                "dst_ip": "192.168.1.1",
                "src_port": log_entry.src_port,
                "dst_port": dst_port,
                "protocol": "TCP",
                "prediction": label,
                "is_attack": True,
                "confidence": log_entry.confidence,
                "anomaly_score": log_entry.anomaly_score,
                "is_anomaly": True,
            })

            # Trigger agent pipeline
            mock_result = PredictionResult(
                label=label,
                is_attack=True,
                confidence=log_entry.confidence,
                anomaly_score=log_entry.anomaly_score,
                is_anomaly=True,
                top_features={"destination_port": 0.069, "flow_iat_mean": 0.029},
            )

            import types
            mock_flow = types.SimpleNamespace(
                src_ip=src_ip,
                dst_ip="192.168.1.1",
                src_port=log_entry.src_port,
                dst_port=dst_port,
                protocol="TCP",
            )

            asyncio.create_task(
                _run_agent_task(log_entry.id, mock_flow, mock_result, features)
            )
            injected += 1

        else:
            # Benign: go through the normal flow queue + ML pipeline
            from ingest.capture import FlowEvent, flow_queue
            features = _base_features()
            pkts = random.randint(5, 40)
            features.update({
                "flow_duration": float(random.randint(200_000, 5_000_000)),
                "total_fwd_packets": float(pkts),
                "total_backward_packets": float(random.randint(3, 35)),
                "flow_bytes_per_s": random.uniform(5_000, 200_000),
                "flow_packets_per_s": random.uniform(5, 100),
                "flow_iat_mean": random.uniform(20_000, 200_000),
                "init_win_bytes_forward": float(random.choice([8192, 16384, 32768, 65535])),
                "init_win_bytes_backward": float(random.choice([8192, 16384, 32768, 65535])),
                "ack_flag_count": float(pkts),
                "syn_flag_count": 1.0, "fin_flag_count": 1.0,
            })
            dst_port = random.choice([80, 443, 22, 25, 53])
            features["destination_port"] = float(dst_port)
            event = FlowEvent(
                src_ip=src_ip, dst_ip="192.168.1.1",
                src_port=random.randint(1024, 65535), dst_port=dst_port,
                protocol="TCP", features=features, timestamp=time.time(),
            )
            try:
                flow_queue.put_nowait(event)
                injected += 1
            except asyncio.QueueFull:
                break

    return {"injected": injected, "attack_ratio": attack_ratio}
