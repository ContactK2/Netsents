"""
NetSentinel LangGraph agent.

Graph:
  START → classify → lookup_reputation → search_history → write_report → END

Each node calls a tool and accumulates findings into AgentState.
run_agent() is the public synchronous entry point called by main.py.
"""

from __future__ import annotations

import logging
import os
from typing import Any, Dict, List, Optional, TypedDict

from langchain_core.messages import AIMessage, HumanMessage, SystemMessage
from langchain_groq import ChatGroq
from langgraph.graph import END, START, StateGraph

from agent.tools import (
    generate_incident_report,
    lookup_ip_reputation,
    query_ml_model,
    search_past_incidents,
)

log = logging.getLogger(__name__)

GROQ_MODEL = "llama-3.3-70b-versatile"
GROQ_API_KEY = os.getenv("GROQ_API_KEY", "")


# ── State schema ───────────────────────────────────────────────────────────────
class AgentState(TypedDict):
    # Input
    src_ip: str
    dst_port: Optional[int]
    flow: Dict[str, Any]
    prediction: str
    confidence: float
    anomaly_score: float

    # Accumulated by nodes
    ml_result: Optional[Dict]
    ip_reputation: Optional[Dict]
    past_incidents: Optional[List[Dict]]

    # Output
    report_markdown: str
    severity: str
    summary: str
    recommended_actions: List[str]
    abuse_confidence_score: Optional[int]
    ip_country: Optional[str]
    error: Optional[str]


# ── Node functions ────────────────────────────────────────────────────────────

def node_classify(state: AgentState) -> AgentState:
    """Call ML model to (re-)classify the flow."""
    log.info("Agent: classifying flow for %s", state["src_ip"])
    try:
        result = query_ml_model.invoke({"flow": state["flow"]})
        return {**state, "ml_result": result}
    except Exception as exc:
        log.error("node_classify error: %s", exc)
        return {**state, "ml_result": None, "error": str(exc)}


def node_lookup_reputation(state: AgentState) -> AgentState:
    """Fetch AbuseIPDB reputation for source IP."""
    log.info("Agent: looking up reputation for %s", state["src_ip"])
    try:
        rep = lookup_ip_reputation.invoke({"ip": state["src_ip"]})
        return {**state, "ip_reputation": rep}
    except Exception as exc:
        log.error("node_lookup_reputation error: %s", exc)
        return {**state, "ip_reputation": {"error": str(exc)}}


def node_search_history(state: AgentState) -> AgentState:
    """Query PostgreSQL for past incidents from this IP."""
    log.info("Agent: searching history for %s:%s", state["src_ip"], state.get("dst_port"))
    try:
        past = search_past_incidents.invoke(
            {"ip": state["src_ip"], "port": state.get("dst_port")}
        )
        return {**state, "past_incidents": past}
    except Exception as exc:
        log.error("node_search_history error: %s", exc)
        return {**state, "past_incidents": []}


def node_write_report(state: AgentState) -> AgentState:
    """Generate structured markdown incident report via Groq LLM."""
    log.info("Agent: generating report for %s", state["src_ip"])
    try:
        findings = {
            "src_ip": state["src_ip"],
            "dst_port": state.get("dst_port"),
            "prediction": state.get("prediction", "unknown"),
            "confidence": state.get("confidence", 0.0),
            "anomaly_score": state.get("anomaly_score", 0.0),
            "ip_reputation": state.get("ip_reputation", {}),
            "past_incidents": state.get("past_incidents", []),
            "ml_result": state.get("ml_result", {}),
        }
        report = generate_incident_report.invoke({"findings": findings})
        return {
            **state,
            "report_markdown": report.get("report_markdown", ""),
            "severity": report.get("severity", "Medium"),
            "summary": report.get("summary", ""),
            "recommended_actions": report.get("recommended_actions", []),
            "abuse_confidence_score": report.get("abuse_confidence_score"),
            "ip_country": report.get("ip_country"),
        }
    except Exception as exc:
        log.error("node_write_report error: %s", exc)
        return {
            **state,
            "report_markdown": f"Report generation failed: {exc}",
            "severity": "Medium",
            "summary": "",
            "recommended_actions": [],
        }


# ── Build graph ───────────────────────────────────────────────────────────────

def _build_graph() -> Any:
    builder = StateGraph(AgentState)

    builder.add_node("classify", node_classify)
    builder.add_node("lookup_reputation", node_lookup_reputation)
    builder.add_node("search_history", node_search_history)
    builder.add_node("write_report", node_write_report)

    builder.add_edge(START, "classify")
    builder.add_edge("classify", "lookup_reputation")
    builder.add_edge("lookup_reputation", "search_history")
    builder.add_edge("search_history", "write_report")
    builder.add_edge("write_report", END)

    return builder.compile()


_graph = None


def _get_graph():
    global _graph
    if _graph is None:
        _graph = _build_graph()
    return _graph


# ── Public entry point ────────────────────────────────────────────────────────

def run_agent(input_data: Dict[str, Any]) -> Dict[str, Any]:
    """
    Synchronous entry point.

    Args:
        input_data: Dict with src_ip, dst_port, flow, prediction,
                    confidence, anomaly_score.

    Returns:
        Dict with report_markdown, severity, summary, recommended_actions,
        abuse_confidence_score, ip_country.
    """
    initial_state: AgentState = {
        "src_ip": input_data.get("src_ip", "0.0.0.0"),
        "dst_port": input_data.get("dst_port"),
        "flow": input_data.get("flow", {}),
        "prediction": input_data.get("prediction", "unknown"),
        "confidence": input_data.get("confidence", 0.0),
        "anomaly_score": input_data.get("anomaly_score", 0.0),
        "ml_result": None,
        "ip_reputation": None,
        "past_incidents": None,
        "report_markdown": "",
        "severity": "Medium",
        "summary": "",
        "recommended_actions": [],
        "abuse_confidence_score": None,
        "ip_country": None,
        "error": None,
    }

    graph = _get_graph()
    final_state = graph.invoke(initial_state)

    return {
        "report_markdown": final_state.get("report_markdown", ""),
        "severity": final_state.get("severity", "Medium"),
        "summary": final_state.get("summary", ""),
        "recommended_actions": final_state.get("recommended_actions", []),
        "abuse_confidence_score": final_state.get("abuse_confidence_score"),
        "ip_country": final_state.get("ip_country"),
    }
