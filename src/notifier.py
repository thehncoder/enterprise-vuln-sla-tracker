"""Automated Slack/Teams-compatible SLA escalation webhook notifier."""

from __future__ import annotations

import ipaddress
import json
import socket
from pathlib import Path
from typing import Optional
from urllib.parse import urlparse

import requests

from src.models import SLAStatus, VulnerabilityFinding


def _validate_webhook_url(url: str) -> None:
    """Enforce HTTPS and reject loopback/private network targets to prevent SSRF."""
    parsed = urlparse(url)
    if parsed.scheme != "https" or not parsed.hostname:
        raise ValueError("Webhook URL must use HTTPS and include a valid hostname.")

    try:
        resolved = socket.gethostbyname(parsed.hostname)
        ip_obj = ipaddress.ip_address(resolved)
        if ip_obj.is_private or ip_obj.is_loopback or ip_obj.is_link_local or ip_obj.is_reserved:
            raise ValueError(f"Blocked non-public webhook destination: {resolved}")
    except socket.gaierror as exc:
        raise ValueError(f"Unable to resolve webhook hostname: {parsed.hostname}") from exc


def build_escalation_payloads(findings: list[VulnerabilityFinding]) -> list[dict]:
    """Generate actionable remediation alert payloads for breached or at-risk findings."""
    escalations = [
        f
        for f in findings
        if f.remediated_at is None and f.sla_status in (SLAStatus.BREACHED, SLAStatus.AT_RISK)
    ]

    grouped: dict[str, list[VulnerabilityFinding]] = {}
    for item in escalations:
        grouped.setdefault(item.owner_team, []).append(item)

    payloads: list[dict] = []
    for team, items in sorted(grouped.items()):
        sorted_items = sorted(items, key=lambda x: x.composite_risk_score, reverse=True)
        lines = []
        for f in sorted_items[:10]:
            urgency = "BREACHED" if f.sla_status == SLAStatus.BREACHED else f"DUE IN {f.days_remaining}d"
            lines.append(
                f"- [{urgency}] {f.cve_id} on {f.asset_host} | CVSS {f.cvss_score} | EPSS {f.epss_score:.2f} | "
                f"Fix: {f.remediation_guidance[:120]}"
            )
        payloads.append(
            {
                "team": team,
                "escalation_count": len(items),
                "title": f"Security SLA Escalation Notice - {team} ({len(items)} Actionable Items)",
                "text": "\n".join(lines),
                "negotiation_note": (
                    "If scheduled downtime blocks immediate patching, document compensating controls "
                    "(ACL restriction, WAF virtual patch, or service isolation) and target maintenance window."
                ),
            }
        )
    return payloads


def dispatch_notifications(
    findings: list[VulnerabilityFinding],
    webhook_url: Optional[str] = None,
    dry_run_output: str | Path = "exports/sla_notifications_preview.json",
) -> list[dict]:
    """Save alert payloads locally in dry-run mode or POST to a validated HTTPS webhook."""
    payloads = build_escalation_payloads(findings)
    out_path = Path(dry_run_output)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(json.dumps(payloads, indent=2), encoding="utf-8")

    if webhook_url:
        _validate_webhook_url(webhook_url)
        for payload in payloads:
            resp = requests.post(webhook_url, json=payload, timeout=8)
            resp.raise_for_status()

    return payloads
