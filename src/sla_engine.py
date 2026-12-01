"""Enterprise SLA categorization, MTTR calculation, breach forecasting, and risk scoring."""

from __future__ import annotations

from collections import defaultdict
from datetime import datetime, timedelta
from typing import Optional

from src.models import SLAStatus, Severity, VulnerabilityFinding, utc_now

DEFAULT_SLA_WINDOWS_DAYS: dict[Severity, int] = {
    Severity.CRITICAL: 15,
    Severity.HIGH: 30,
    Severity.MEDIUM: 60,
    Severity.LOW: 90,
    Severity.INFO: 180,
}

_ASSET_CRITICALITY_BOOST: dict[str, float] = {
    "tier-0": 1.25,
    "critical": 1.20,
    "high": 1.10,
    "medium": 1.00,
    "low": 0.90,
}


class SLAEngine:
    """Evaluates enterprise remediation SLAs, composite risk, MTTR, and team compliance."""

    def __init__(self, sla_windows: Optional[dict[Severity, int]] = None) -> None:
        self.sla_windows = sla_windows or DEFAULT_SLA_WINDOWS_DAYS

    def evaluate_finding(
        self,
        finding: VulnerabilityFinding,
        reference_time: Optional[datetime] = None,
    ) -> VulnerabilityFinding:
        """Compute SLA window, due date, current SLA status, and composite risk score."""
        now = reference_time or utc_now()
        sla_days = self.sla_windows.get(finding.severity, 60)

        # Escalate SLA to Critical (15d) if High finding has active high exploit probability (EPSS >= 0.50).
        if finding.severity == Severity.HIGH and finding.epss_score >= 0.50:
            sla_days = min(sla_days, self.sla_windows[Severity.CRITICAL])

        due_date = finding.discovered_at + timedelta(days=sla_days)
        finding.sla_days = sla_days
        finding.due_date = due_date

        if finding.remediated_at is not None:
            finding.days_open = max(0, (finding.remediated_at - finding.discovered_at).days)
            finding.days_remaining = (due_date - finding.remediated_at).days
            finding.sla_status = (
                SLAStatus.REMEDIATED_ON_TIME
                if finding.remediated_at <= due_date
                else SLAStatus.REMEDIATED_LATE
            )
        else:
            finding.days_open = max(0, (now - finding.discovered_at).days)
            finding.days_remaining = (due_date - now).days
            if finding.days_remaining < 0:
                finding.sla_status = SLAStatus.BREACHED
            elif finding.days_remaining <= 5:
                finding.sla_status = SLAStatus.AT_RISK
            else:
                finding.sla_status = SLAStatus.ON_TRACK

        finding.composite_risk_score = self.compute_composite_risk(finding)
        return finding

    @staticmethod
    def compute_composite_risk(finding: VulnerabilityFinding) -> float:
        """Blend CVSS v3.1 (65%), EPSS exploit probability (35%), and asset criticality."""
        base = (finding.cvss_score * 0.65) + ((finding.epss_score * 10.0) * 0.35)
        multiplier = _ASSET_CRITICALITY_BOOST.get(finding.asset_criticality.strip().lower(), 1.0)
        return round(min(10.0, base * multiplier), 2)

    def evaluate_all(
        self,
        findings: list[VulnerabilityFinding],
        reference_time: Optional[datetime] = None,
    ) -> list[VulnerabilityFinding]:
        """Evaluate SLA status and risk scores across a collection of findings."""
        now = reference_time or utc_now()
        return [self.evaluate_finding(f, reference_time=now) for f in findings]

    @staticmethod
    def summarize_portfolio(findings: list[VulnerabilityFinding]) -> dict:
        """Produce executive metrics: MTTR, breach counts, 7/14-day forecasts, and team SLAs."""
        open_findings = [f for f in findings if f.remediated_at is None]
        remediated = [f for f in findings if f.remediated_at is not None]

        breached = [f for f in open_findings if f.sla_status == SLAStatus.BREACHED]
        at_risk = [f for f in open_findings if f.sla_status == SLAStatus.AT_RISK]
        forecast_7d = [f for f in open_findings if 0 <= f.days_remaining <= 7]
        forecast_14d = [f for f in open_findings if 0 <= f.days_remaining <= 14]

        mttr_overall = (
            round(sum(f.days_open for f in remediated) / len(remediated), 2) if remediated else 0.0
        )

        mttr_by_severity: dict[str, float] = {}
        sev_buckets: dict[str, list[int]] = defaultdict(list)
        for f in remediated:
            sev_buckets[f.severity.value].append(f.days_open)
        for sev, durations in sev_buckets.items():
            mttr_by_severity[sev] = round(sum(durations) / len(durations), 2)

        team_stats: dict[str, dict] = {}
        by_team: dict[str, list[VulnerabilityFinding]] = defaultdict(list)
        for f in findings:
            by_team[f.owner_team].append(f)

        for team, items in sorted(by_team.items()):
            team_open = [i for i in items if i.remediated_at is None]
            team_closed = [i for i in items if i.remediated_at is not None]
            team_breached = [i for i in team_open if i.sla_status == SLAStatus.BREACHED]
            compliant_count = sum(
                1
                for i in items
                if i.sla_status in (SLAStatus.ON_TRACK, SLAStatus.AT_RISK, SLAStatus.REMEDIATED_ON_TIME)
            )
            compliance_pct = round((compliant_count / len(items)) * 100.0, 1) if items else 100.0
            team_mttr = (
                round(sum(i.days_open for i in team_closed) / len(team_closed), 2) if team_closed else 0.0
            )
            team_stats[team] = {
                "total": len(items),
                "open": len(team_open),
                "remediated": len(team_closed),
                "breached": len(team_breached),
                "compliance_pct": compliance_pct,
                "mttr_days": team_mttr,
            }

        total_compliant = sum(
            1
            for f in findings
            if f.sla_status in (SLAStatus.ON_TRACK, SLAStatus.AT_RISK, SLAStatus.REMEDIATED_ON_TIME)
        )
        overall_compliance = round((total_compliant / len(findings)) * 100.0, 1) if findings else 100.0

        return {
            "total_findings": len(findings),
            "open_findings": len(open_findings),
            "remediated_findings": len(remediated),
            "breached_findings": len(breached),
            "at_risk_findings": len(at_risk),
            "forecast_breach_7d": len(forecast_7d),
            "forecast_breach_14d": len(forecast_14d),
            "overall_sla_compliance_pct": overall_compliance,
            "mttr_days_overall": mttr_overall,
            "mttr_by_severity": mttr_by_severity,
            "team_compliance": team_stats,
        }
