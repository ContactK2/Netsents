"""
LangGraph tool definitions for NetSentinel agent.

Tools:
  query_ml_model          — calls /predict endpoint
  lookup_ip_reputation    — hits AbuseIPDB API
  search_past_incidents   — queries PostgreSQL history
  generate_incident_report — uses Groq LLM to write structured report
"""

from __future__ import annotations

import json
import logging
import os
import re
from datetime import datetime
from typing import Any, Dict, List, Optional

import httpx
from langchain_core.tools import tool
from sqlalchemy import desc, or_, select, text

log = logging.getLogger(__name__)

BACKEND_URL = os.getenv("BACKEND_URL", "http://localhost:8000")
ABUSEIPDB_API_KEY = os.getenv("ABUSEIPDB_API_KEY", "")
ABUSEIPDB_URL = "https://api.abuseipdb.com/api/v2/check"

# ── Tool 1: ML model ──────────────────────────────────────────────────────────

@tool
def query_ml_model(flow: Dict[str, Any]) -> Dict[str, Any]:
    """
    Submit a traffic flow dict to the NetSentinel ML model for classification.

    Args:
        flow: Dict containing network flow features (destination_port,
              flow_duration, total_fwd_packets, etc.)

    Returns:
        Dict with prediction, is_attack, confidence, anomaly_score, is_anomaly,
        and top_features.
    """
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.post(f"{BACKEND_URL}/predict", json=flow)
            resp.raise_for_status()
            return resp.json()
    except Exception as exc:
        log.error("query_ml_model failed: %s", exc)
        return {
            "prediction": "ERROR",
            "is_attack": False,
            "confidence": 0.0,
            "error": str(exc),
        }


# ── Tool 2: IP reputation ─────────────────────────────────────────────────────

@tool
def lookup_ip_reputation(ip: str) -> Dict[str, Any]:
    """
    Look up the reputation of an IP address using AbuseIPDB.

    Args:
        ip: IPv4 or IPv6 address string.

    Returns:
        Dict with abuseConfidenceScore, countryCode, domain, isp, usageType,
        totalReports, lastReportedAt. Returns error key if API call fails.
    """
    if not ABUSEIPDB_API_KEY or ABUSEIPDB_API_KEY == "your_abuseipdb_api_key_here":
        log.warning("AbuseIPDB API key not configured — returning mock data")
        return {
            "abuseConfidenceScore": 0,
            "countryCode": "XX",
            "isp": "Unknown",
            "totalReports": 0,
            "note": "AbuseIPDB key not configured",
        }
    try:
        with httpx.Client(timeout=10.0) as client:
            resp = client.get(
                ABUSEIPDB_URL,
                headers={"Key": ABUSEIPDB_API_KEY, "Accept": "application/json"},
                params={"ipAddress": ip, "maxAgeInDays": 90},
            )
            resp.raise_for_status()
            data = resp.json().get("data", {})
            return {
                "abuseConfidenceScore": data.get("abuseConfidenceScore", 0),
                "countryCode": data.get("countryCode", ""),
                "domain": data.get("domain", ""),
                "isp": data.get("isp", ""),
                "usageType": data.get("usageType", ""),
                "totalReports": data.get("totalReports", 0),
                "lastReportedAt": data.get("lastReportedAt", ""),
                "isPublic": data.get("isPublic", True),
                "isWhitelisted": data.get("isWhitelisted", False),
            }
    except Exception as exc:
        log.error("lookup_ip_reputation failed for %s: %s", ip, exc)
        return {"error": str(exc), "ip": ip}


# ── Tool 3: Historical incidents ──────────────────────────────────────────────

@tool
def search_past_incidents(ip: str, port: Optional[int] = None) -> List[Dict[str, Any]]:
    """
    Search PostgreSQL for historical incidents matching the given source IP
    and optionally destination port.

    Args:
        ip:   Source IP address to search for.
        port: Optional destination port number.

    Returns:
        List of past incident dicts (id, created_at, attack_type, severity,
        summary). Empty list if none found or DB unavailable.
    """
    from db.models import AsyncSessionLocal, Incident

    import asyncio

    async def _query() -> List[Dict]:
        async with AsyncSessionLocal() as db:
            q = (
                select(Incident)
                .where(Incident.src_ip == ip)
                .order_by(desc(Incident.created_at))
                .limit(10)
            )
            if port is not None:
                q = q.where(Incident.dst_port == port)
            rows = (await db.execute(q)).scalars().all()
            return [
                {
                    "id": r.id,
                    "created_at": r.created_at.isoformat() if r.created_at else None,
                    "attack_type": r.attack_type,
                    "severity": r.severity,
                    "summary": r.summary or "",
                    "abuse_confidence_score": r.abuse_confidence_score,
                }
                for r in rows
            ]

    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            import concurrent.futures
            with concurrent.futures.ThreadPoolExecutor() as pool:
                future = pool.submit(asyncio.run, _query())
                return future.result(timeout=10)
        else:
            return loop.run_until_complete(_query())
    except Exception as exc:
        log.error("search_past_incidents failed: %s", exc)
        return []


# ── Tool 4: Generate report ───────────────────────────────────────────────────

@tool
def generate_incident_report(findings: Dict[str, Any]) -> Dict[str, Any]:
    """
    Use the Groq LLM to generate a structured markdown incident report.

    Args:
        findings: Dict containing:
            - src_ip (str)
            - dst_port (int)
            - prediction (str)
            - confidence (float)
            - anomaly_score (float)
            - ip_reputation (dict from lookup_ip_reputation)
            - past_incidents (list from search_past_incidents)
            - ml_result (dict from query_ml_model)

    Returns:
        Dict with:
            - report_markdown (str): full markdown report
            - severity (str): Low | Medium | High | Critical
            - summary (str): one-paragraph executive summary
            - recommended_actions (list[str])
    """
    from langchain_groq import ChatGroq

    groq_key = os.getenv("GROQ_API_KEY", "")
    if not groq_key or groq_key == "your_groq_api_key_here":
        return _mock_report(findings)

    llm = ChatGroq(model="llama-3.3-70b-versatile", temperature=0.2, groq_api_key=groq_key)

    src_ip = findings.get("src_ip", "unknown")
    dst_port = findings.get("dst_port", "unknown")
    prediction = findings.get("prediction", "unknown")
    confidence = findings.get("confidence", 0.0)
    anomaly_score = findings.get("anomaly_score", 0.0)
    reputation = findings.get("ip_reputation", {})
    past = findings.get("past_incidents", [])

    prompt = f"""You are a senior cybersecurity analyst for NetSentinel IDS.

## Incident Data

**Source IP:** {src_ip}
**Destination Port:** {dst_port}
**ML Prediction:** {prediction} (confidence: {confidence:.1%})
**Anomaly Score:** {anomaly_score:.4f}

**IP Reputation (AbuseIPDB):**
```json
{json.dumps(reputation, indent=2)}
```

**Historical Incidents for this IP ({len(past)} found):**
```json
{json.dumps(past[:5], indent=2)}
```

## Task

Write a structured cybersecurity incident report in markdown. Include:

1. **Severity Rating** — choose exactly one: `Low` | `Medium` | `High` | `Critical`
   - Critical: confirmed attack, high abuse score, repeat offender, sensitive port
   - High: likely attack, some reputation signal or port sensitivity
   - Medium: suspicious traffic, anomaly detected, low confidence
   - Low: borderline, single anomaly signal

2. **Executive Summary** — 2-3 sentences for non-technical stakeholders

3. **Technical Findings** — what the ML model detected, anomaly analysis, IP reputation details

4. **Historical Context** — what past incidents (if any) show about this IP

5. **Recommended Actions** — numbered list of concrete defensive steps

Format your response as:

---
## SEVERITY: [Low|Medium|High|Critical]

## Executive Summary
[text]

## Technical Findings
[text]

## Historical Context
[text]

## Recommended Actions
1. [action]
2. [action]
...
---
"""

    try:
        response = llm.invoke(prompt)
        report_md = response.content

        # Extract severity
        severity_match = re.search(r"## SEVERITY:\s*(Low|Medium|High|Critical)", report_md, re.IGNORECASE)
        severity = severity_match.group(1) if severity_match else "Medium"

        # Extract summary
        summary_match = re.search(
            r"## Executive Summary\s*\n(.*?)(?=\n##|\Z)", report_md, re.DOTALL
        )
        summary = summary_match.group(1).strip() if summary_match else ""

        # Extract recommended actions
        actions_match = re.search(
            r"## Recommended Actions\s*\n(.*?)(?=\n##|\Z)", report_md, re.DOTALL
        )
        actions_text = actions_match.group(1).strip() if actions_match else ""
        recommended_actions = [
            re.sub(r"^\d+\.\s*", "", line).strip()
            for line in actions_text.splitlines()
            if line.strip() and re.match(r"^\d+\.", line.strip())
        ]

        return {
            "report_markdown": report_md,
            "severity": severity,
            "summary": summary,
            "recommended_actions": recommended_actions,
            "abuse_confidence_score": reputation.get("abuseConfidenceScore"),
            "ip_country": reputation.get("countryCode"),
        }

    except Exception as exc:
        log.error("generate_incident_report LLM call failed: %s", exc)
        return _mock_report(findings)


def _mock_report(findings: Dict) -> Dict:
    """Fallback report when Groq is not configured."""
    src_ip = findings.get("src_ip", "unknown")
    prediction = findings.get("prediction", "unknown")
    confidence = findings.get("confidence", 0.0)

    report = f"""---
## SEVERITY: Medium

## Executive Summary
Suspicious traffic was detected from {src_ip}. The ML model classified the flow as **{prediction}** with {confidence:.1%} confidence. Further investigation is recommended.

## Technical Findings
- ML Prediction: {prediction}
- Confidence: {confidence:.1%}
- Anomaly Score: {findings.get('anomaly_score', 0):.4f}

## Historical Context
No historical context available (Groq API not configured).

## Recommended Actions
1. Investigate source IP {src_ip} manually
2. Review firewall logs for additional activity
3. Configure Groq API key for full AI-powered reports
---"""

    return {
        "report_markdown": report,
        "severity": "Medium",
        "summary": f"Suspicious {prediction} traffic from {src_ip} detected with {confidence:.1%} confidence.",
        "recommended_actions": [
            f"Investigate source IP {src_ip}",
            "Review firewall logs",
            "Configure Groq API key for enhanced reports",
        ],
        "abuse_confidence_score": None,
        "ip_country": None,
    }
