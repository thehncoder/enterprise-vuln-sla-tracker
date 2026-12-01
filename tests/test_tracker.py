"""Unit tests for Enterprise Vulnerability Lifecycle & SLA Remediation Tracker."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from src.database import VulnerabilityRepository
from src.epss_client import EPSSClient
from src.exporter import export_executive_excel, export_powerbi_star_schema
from src.models import SLAStatus, STRIDECategory, Severity, VulnerabilityFinding
from src.notifier import _validate_webhook_url, build_escalation_payloads
from src.parsers import classify_stride, parse_nessus_csv, parse_nvd_json
from src.sla_engine import SLAEngine


def _make_finding(
    finding_id: str = "abc123",
    severity: Severity = Severity.CRITICAL,
    cvss: float = 9.8,
    epss: float = 0.0,
    days_ago: int = 10,
    remediated_days_after_discovery: int | None = None,
) -> VulnerabilityFinding:
    now = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    discovered = now - timedelta(days=days_ago)
    remediated = (
        discovered + timedelta(days=remediated_days_after_discovery)
        if remediated_days_after_discovery is not None
        else None
    )
    return VulnerabilityFinding(
        finding_id=finding_id,
        cve_id="CVE-2024-9999",
        title="Test Remote Code Execution",
        asset_host="prod-app-01",
        asset_ip="10.0.1.5",
        asset_criticality="Critical",
        owner_team="AppSec Engineering",
        source_scanner="Nessus",
        cvss_score=cvss,
        severity=severity,
        discovered_at=discovered,
        epss_score=epss,
        remediated_at=remediated,
        remediation_guidance="Apply vendor security patch.",
    )


def test_sla_windows_and_breach_detection() -> None:
    ref = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    engine = SLAEngine()

    # Critical (15d SLA) discovered 20d ago -> Breached
    crit_breached = engine.evaluate_finding(_make_finding("1", Severity.CRITICAL, 9.8, days_ago=20), reference_time=ref)
    assert crit_breached.sla_days == 15
    assert crit_breached.sla_status == SLAStatus.BREACHED
    assert crit_breached.days_remaining == -5

    # High (30d SLA) discovered 27d ago -> At Risk (3d left <= 5d)
    high_at_risk = engine.evaluate_finding(_make_finding("2", Severity.HIGH, 7.5, days_ago=27), reference_time=ref)
    assert high_at_risk.sla_days == 30
    assert high_at_risk.sla_status == SLAStatus.AT_RISK

    # High with EPSS >= 0.50 escalates to 15d Critical SLA -> 18d ago is Breached
    high_epss_escalated = engine.evaluate_finding(
        _make_finding("3", Severity.HIGH, 7.8, epss=0.72, days_ago=18),
        reference_time=ref,
    )
    assert high_epss_escalated.sla_days == 15
    assert high_epss_escalated.sla_status == SLAStatus.BREACHED

    # Medium (60d SLA) discovered 10d ago -> On Track
    med_ok = engine.evaluate_finding(_make_finding("4", Severity.MEDIUM, 5.5, days_ago=10), reference_time=ref)
    assert med_ok.sla_days == 60
    assert med_ok.sla_status == SLAStatus.ON_TRACK


def test_mttr_and_team_compliance_metrics() -> None:
    ref = datetime(2026, 12, 1, 12, 0, tzinfo=timezone.utc)
    engine = SLAEngine()
    findings = engine.evaluate_all(
        [
            _make_finding("a", Severity.CRITICAL, 9.8, days_ago=12, remediated_days_after_discovery=4),
            _make_finding("b", Severity.HIGH, 8.0, days_ago=20, remediated_days_after_discovery=10),
            _make_finding("c", Severity.CRITICAL, 9.8, days_ago=20, remediated_days_after_discovery=None),
        ],
        reference_time=ref,
    )
    summary = engine.summarize_portfolio(findings)
    assert summary["total_findings"] == 3
    assert summary["remediated_findings"] == 2
    assert summary["breached_findings"] == 1
    assert summary["mttr_days_overall"] == 7.0
    assert summary["team_compliance"]["AppSec Engineering"]["compliance_pct"] == 66.7


def test_parsers_and_stride_classification() -> None:
    root = Path(__file__).resolve().parent.parent
    nessus = parse_nessus_csv(root / "data" / "samples" / "nessus_enterprise_scan.csv")
    nvd = parse_nvd_json(root / "data" / "samples" / "nvd_feed_sample.json")

    assert len(nessus) >= 15
    assert len(nvd) == 3
    assert classify_stride("MOVEit Transfer SQL Injection") == STRIDECategory.TAMPERING
    assert classify_stride("TLS 1.0 Weak Cipher Disclosure") == STRIDECategory.INFO_DISCLOSURE


def test_sqlite_lifecycle_and_exports(tmp_path: Path) -> None:
    root = Path(__file__).resolve().parent.parent
    findings = parse_nessus_csv(root / "data" / "samples" / "nessus_enterprise_scan.csv")
    EPSSClient(cache_path=tmp_path / "epss_cache.json").enrich_findings(findings, allow_network=False)
    evaluated = SLAEngine().evaluate_all(findings)

    repo = VulnerabilityRepository(db_path=tmp_path / "test.db")
    inserted = repo.upsert_findings(evaluated)
    assert inserted == len(evaluated)

    loaded = repo.list_findings()
    assert len(loaded) == len(evaluated)

    open_finding = next(f for f in loaded if f.remediated_at is None)
    assert repo.mark_remediated(open_finding.finding_id, compensating_controls="WAF virtual patch")

    pbi = export_powerbi_star_schema(loaded, output_dir=tmp_path / "powerbi")
    assert all(path.exists() for path in pbi.values())

    xlsx = export_executive_excel(loaded, output_path=tmp_path / "exec.xlsx")
    assert xlsx.exists()

    payloads = build_escalation_payloads(loaded)
    assert isinstance(payloads, list)


def test_webhook_ssrf_guard() -> None:
    with pytest.raises(ValueError):
        _validate_webhook_url("http://hooks.slack.com/services/T00/B00/XXX")
    with pytest.raises(ValueError):
        _validate_webhook_url("https://127.0.0.1/webhook")
