"""Parsers for Nessus CSV exports and NVD JSON 2.0 vulnerability feeds."""

from __future__ import annotations

import csv
import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from src.models import Severity, STRIDECategory, VulnerabilityFinding, utc_now

_STRIDE_RULES: list[tuple[tuple[str, ...], STRIDECategory]] = [
    (
        ("spoof", "authentication", "credential", "impersonat", "jwt", "kerberos", "ntlm", "phish"),
        STRIDECategory.SPOOFING,
    ),
    (
        ("tamper", "injection", "sql", "xss", "deserializ", "integrity", "csrf", "xxe", "overwrite"),
        STRIDECategory.TAMPERING,
    ),
    (
        ("audit", "logging", "repudiat", "log4j", "syslog", "evtx"),
        STRIDECategory.REPUDIATION,
    ),
    (
        ("disclosure", "leak", "exposure", "cleartext", "tls", "ssl", "heartbleed", "traversal", "read"),
        STRIDECategory.INFO_DISCLOSURE,
    ),
    (
        ("denial", "dos", "ddos", "exhaustion", "crash", "overflow", "hang", "flood"),
        STRIDECategory.DENIAL_OF_SERVICE,
    ),
    (
        ("privilege", "rce", "remote code", "execution", "root", "admin", "escalation", "smb", "printnightmare"),
        STRIDECategory.ELEVATION_OF_PRIVILEGE,
    ),
]


def classify_stride(title: str, description: str = "") -> STRIDECategory:
    """Classify a vulnerability into a STRIDE threat category using keyword heuristics."""
    haystack = f"{title} {description}".lower()
    for keywords, category in _STRIDE_RULES:
        if any(kw in haystack for kw in keywords):
            return category
    return STRIDECategory.ELEVATION_OF_PRIVILEGE


def _parse_datetime(raw: str | None) -> datetime:
    """Parse ISO-8601 or common YYYY-MM-DD timestamps into UTC-aware datetime."""
    if not raw:
        return utc_now()
    cleaned = raw.strip()
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S.%fZ", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(cleaned, fmt)
            return dt.replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    try:
        dt = datetime.fromisoformat(cleaned.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)
    except ValueError:
        return utc_now()


def _make_finding_id(scanner: str, cve_id: str, asset_host: str, title: str) -> str:
    """Create a deterministic finding ID for idempotent ingestion across scan runs."""
    raw = f"{scanner.lower()}|{cve_id.upper()}|{asset_host.lower()}|{title.lower()}"
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()[:16]


def parse_nessus_csv(csv_path: str | Path) -> list[VulnerabilityFinding]:
    """Parse a Nessus-formatted CSV export into normalized VulnerabilityFinding objects."""
    path = Path(csv_path)
    findings: list[VulnerabilityFinding] = []

    with path.open("r", encoding="utf-8-sig", newline="") as handle:
        reader = csv.DictReader(handle)
        for row in reader:
            cve_id = (row.get("CVE") or row.get("cve_id") or "N/A").strip().upper()
            title = (row.get("Name") or row.get("Synopsis") or row.get("title") or "Untitled Finding").strip()
            host = (row.get("Host") or row.get("asset_host") or "unknown-host").strip()
            ip = (row.get("IP") or row.get("asset_ip") or host).strip()
            team = (row.get("Owner Team") or row.get("owner_team") or "Platform Infrastructure").strip()
            criticality = (row.get("Asset Criticality") or row.get("asset_criticality") or "Medium").strip()
            description = (row.get("Description") or "").strip()
            solution = (row.get("Solution") or row.get("remediation_guidance") or "Apply vendor security patch.").strip()

            raw_cvss = row.get("CVSS v3.0 Base Score") or row.get("CVSS v3.1") or row.get("cvss_score") or "0"
            try:
                cvss_score = max(0.0, min(10.0, float(raw_cvss)))
            except ValueError:
                cvss_score = 0.0

            risk_label = (row.get("Risk") or row.get("severity") or "").strip()
            severity = Severity.from_cvss(cvss_score) if cvss_score > 0 else Severity.from_label(risk_label)
            if severity == Severity.INFO:
                continue

            discovered_at = _parse_datetime(row.get("Discovered At") or row.get("discovered_at"))
            remediated_raw = (row.get("Remediated At") or row.get("remediated_at") or "").strip()
            remediated_at = _parse_datetime(remediated_raw) if remediated_raw else None

            finding_id = _make_finding_id("nessus", cve_id, host, title)
            findings.append(
                VulnerabilityFinding(
                    finding_id=finding_id,
                    cve_id=cve_id,
                    title=title,
                    asset_host=host,
                    asset_ip=ip,
                    asset_criticality=criticality,
                    owner_team=team,
                    source_scanner="Nessus",
                    cvss_score=cvss_score,
                    severity=severity,
                    discovered_at=discovered_at,
                    remediated_at=remediated_at,
                    remediation_guidance=solution,
                    stride_category=classify_stride(title, description),
                    compensating_controls=(row.get("Compensating Controls") or "").strip(),
                )
            )
    return findings


def parse_nvd_json(json_path: str | Path, default_host: str = "enterprise-catalog", default_team: str = "AppSec") -> list[VulnerabilityFinding]:
    """Parse an NVD JSON 2.0 feed file into normalized VulnerabilityFinding objects."""
    path = Path(json_path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    vulnerabilities: Iterable[dict] = payload.get("vulnerabilities", [])
    findings: list[VulnerabilityFinding] = []

    for entry in vulnerabilities:
        cve = entry.get("cve", {})
        cve_id = (cve.get("id") or "N/A").strip().upper()
        descriptions = cve.get("descriptions", [])
        en_desc = next((d.get("value", "") for d in descriptions if d.get("lang") == "en"), "")
        title = en_desc[:110].rstrip() + ("..." if len(en_desc) > 110 else "") if en_desc else cve_id

        metrics = cve.get("metrics", {})
        cvss_score = 0.0
        for key in ("cvssMetricV31", "cvssMetricV30"):
            metric_list = metrics.get(key)
            if metric_list:
                cvss_data = metric_list[0].get("cvssData", {})
                cvss_score = float(cvss_data.get("baseScore", 0.0))
                break

        severity = Severity.from_cvss(cvss_score)
        if severity == Severity.INFO:
            continue

        asset_host = entry.get("asset_host", default_host)
        owner_team = entry.get("owner_team", default_team)
        criticality = entry.get("asset_criticality", "High")
        discovered_at = _parse_datetime(cve.get("published"))
        guidance = entry.get("remediation_guidance", f"Review vendor advisory for {cve_id} and apply patched release.")

        findings.append(
            VulnerabilityFinding(
                finding_id=_make_finding_id("nvd", cve_id, asset_host, title),
                cve_id=cve_id,
                title=title,
                asset_host=asset_host,
                asset_ip=entry.get("asset_ip", "10.20.0.1"),
                asset_criticality=criticality,
                owner_team=owner_team,
                source_scanner="NVD-API-2.0",
                cvss_score=cvss_score,
                severity=severity,
                discovered_at=discovered_at,
                remediation_guidance=guidance,
                stride_category=classify_stride(cve_id, en_desc),
            )
        )
    return findings
