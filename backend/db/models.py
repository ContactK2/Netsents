"""
SQLAlchemy ORM models + async engine setup for NetSentinel.

Tables:
  traffic_logs — every classified flow (raw data + ML result)
  incidents    — agent-generated reports for anomalous flows
"""

from __future__ import annotations

import os
from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    Column,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    func,
)
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker, create_async_engine
from sqlalchemy.orm import DeclarativeBase, relationship

DATABASE_URL = os.getenv("DATABASE_URL", "postgresql://netsentinel:netsentinel_secret@localhost:5432/netsentinel")

# asyncpg driver
ASYNC_DATABASE_URL = DATABASE_URL.replace("postgresql://", "postgresql+asyncpg://")

engine = create_async_engine(ASYNC_DATABASE_URL, echo=False, pool_pre_ping=True)
AsyncSessionLocal = async_sessionmaker(engine, expire_on_commit=False, class_=AsyncSession)


class Base(DeclarativeBase):
    pass


class TrafficLog(Base):
    __tablename__ = "traffic_logs"

    id = Column(Integer, primary_key=True, index=True)
    timestamp = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    # Flow identifiers
    src_ip = Column(String(45), index=True)
    dst_ip = Column(String(45), index=True)
    src_port = Column(Integer, nullable=True)
    dst_port = Column(Integer, nullable=True)
    protocol = Column(String(10), nullable=True)

    # ML result
    prediction = Column(String(100))       # e.g. "DoS Hulk"
    is_attack = Column(Boolean, default=False)
    confidence = Column(Float)
    anomaly_score = Column(Float)
    is_anomaly = Column(Boolean, default=False)

    # Raw flow features stored as JSON for agent lookup
    flow_data = Column(JSON, nullable=True)

    # Relationship
    incident = relationship("Incident", back_populates="traffic_log", uselist=False)


class Incident(Base):
    __tablename__ = "incidents"

    id = Column(Integer, primary_key=True, index=True)
    traffic_log_id = Column(Integer, ForeignKey("traffic_logs.id"), unique=True, index=True)
    created_at = Column(DateTime(timezone=True), server_default=func.now(), index=True)

    src_ip = Column(String(45), index=True)
    dst_port = Column(Integer, nullable=True)
    attack_type = Column(String(100))

    # Severity: Low | Medium | High | Critical
    severity = Column(String(20), default="Medium")

    # AbuseIPDB result
    abuse_confidence_score = Column(Integer, nullable=True)
    ip_country = Column(String(10), nullable=True)

    # Full markdown report from Groq/agent
    report_markdown = Column(Text)

    # Summary fields parsed from report
    summary = Column(Text, nullable=True)
    recommended_actions = Column(JSON, nullable=True)   # list[str]

    traffic_log = relationship("TrafficLog", back_populates="incident")


async def init_db() -> None:
    """Create all tables (idempotent)."""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def get_db():
    """FastAPI dependency — yields an AsyncSession."""
    async with AsyncSessionLocal() as session:
        yield session
