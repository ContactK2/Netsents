"""
Optional Slack webhook alerting for Critical/High incidents.
Called from main.py after an incident is persisted.
"""

from __future__ import annotations

import logging
import os
from typing import Optional

import httpx

log = logging.getLogger(__name__)
SLACK_WEBHOOK_URL = os.getenv("SLACK_WEBHOOK_URL", "")


SEVERITY_EMOJI = {
    "Critical": "🚨",
    "High": "🔴",
    "Medium": "🟠",
    "Low": "🟡",
}


async def send_slack_alert(
    severity: str,
    attack_type: str,
    src_ip: str,
    dst_port: Optional[int],
    incident_id: int,
    summary: Optional[str] = None,
) -> None:
    if not SLACK_WEBHOOK_URL:
        return

    emoji = SEVERITY_EMOJI.get(severity, "⚠️")
    port_str = f":{dst_port}" if dst_port else ""

    payload = {
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"{emoji} NetSentinel — {severity} Incident #{incident_id}",
                },
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Attack Type:*\n{attack_type}"},
                    {"type": "mrkdwn", "text": f"*Source:*\n`{src_ip}{port_str}`"},
                    {"type": "mrkdwn", "text": f"*Severity:*\n{severity}"},
                    {"type": "mrkdwn", "text": f"*Incident ID:*\n#{incident_id}"},
                ],
            },
        ]
    }

    if summary:
        payload["blocks"].append({
            "type": "section",
            "text": {"type": "mrkdwn", "text": f"*Summary:*\n{summary[:300]}"},
        })

    try:
        async with httpx.AsyncClient(timeout=5.0) as client:
            resp = await client.post(SLACK_WEBHOOK_URL, json=payload)
            resp.raise_for_status()
            log.info("Slack alert sent for incident #%d", incident_id)
    except Exception as exc:
        log.warning("Slack alert failed: %s", exc)
