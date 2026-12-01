"""SQLite persistence layer for enterprise vulnerability lifecycle tracking."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Optional

from src.models import SLAStatus, STRIDECategory, Severity, VulnerabilityFinding, utc_now

_SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS vulnerabilities (
    finding_id TEXT PRIMARY KEY,
    cve_id TEXT NOT NULL,
    title TEXT NOT NULL,
    asset_host TEXT NOT NULL,
    asset_ip TEXT NOT NULL,
    asset_criticality TEXT NOT NULL,
    owner_team TEXT NOT NULL,
    source_scanner TEXT NOT NULL,
    cvss_score REAL NOT NULL,
    severity TEXT NOT NULL,
    epss_score REAL NOT NULL DEFAULT 0.0,
    epss_percentile REAL NOT NULL DEFAULT 0.0,
    stride_category TEXT NOT NULL,
    discovered_at TEXT NOT NULL,
    remediated_at TEXT,
    remediation_guidance TEXT NOT NULL,
    sla_days INTEGER NOT NULL,
    due_date TEXT NOT NULL,
    sla_status TEXT NOT NULL,
    composite_risk_score REAL NOT NULL,
    days_open INTEGER NOT NULL,
    days_remaining INTEGER NOT NULL,
    compensating_controls TEXT NOT NULL DEFAULT '',
    tags_json TEXT NOT NULL DEFAULT '[]',
    updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_vuln_owner_team ON vulnerabilities (owner_team);
CREATE INDEX IF NOT EXISTS idx_vuln_severity ON vulnerabilities (severity);
CREATE INDEX IF NOT EXISTS idx_vuln_sla_status ON vulnerabilities (sla_status);
"""


class VulnerabilityRepository:
    """Thread-safe parameterized SQLite repository for vulnerability findings."""

    def __init__(self, db_path: str | Path = "data/vuln_sla_tracker.db") -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        with self._connect() as conn:
            conn.executescript(_SCHEMA_SQL)

    def upsert_findings(self, findings: list[VulnerabilityFinding]) -> int:
        """Insert or update findings idempotently while preserving manual remediation timestamps."""
        now_iso = utc_now().isoformat()
        sql = """
        INSERT INTO vulnerabilities (
            finding_id, cve_id, title, asset_host, asset_ip, asset_criticality,
            owner_team, source_scanner, cvss_score, severity, epss_score, epss_percentile,
            stride_category, discovered_at, remediated_at, remediation_guidance,
            sla_days, due_date, sla_status, composite_risk_score, days_open,
            days_remaining, compensating_controls, tags_json, updated_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(finding_id) DO UPDATE SET
            epss_score = excluded.epss_score,
            epss_percentile = excluded.epss_percentile,
            cvss_score = excluded.cvss_score,
            severity = excluded.severity,
            sla_days = excluded.sla_days,
            due_date = excluded.due_date,
            sla_status = CASE
                WHEN vulnerabilities.remediated_at IS NOT NULL THEN vulnerabilities.sla_status
                ELSE excluded.sla_status
            END,
            composite_risk_score = excluded.composite_risk_score,
            days_open = CASE
                WHEN vulnerabilities.remediated_at IS NOT NULL THEN vulnerabilities.days_open
                ELSE excluded.days_open
            END,
            days_remaining = CASE
                WHEN vulnerabilities.remediated_at IS NOT NULL THEN vulnerabilities.days_remaining
                ELSE excluded.days_remaining
            END,
            remediated_at = COALESCE(vulnerabilities.remediated_at, excluded.remediated_at),
            updated_at = excluded.updated_at;
        """
        rows = [
            (
                f.finding_id,
                f.cve_id,
                f.title,
                f.asset_host,
                f.asset_ip,
                f.asset_criticality,
                f.owner_team,
                f.source_scanner,
                f.cvss_score,
                f.severity.value,
                f.epss_score,
                f.epss_percentile,
                f.stride_category.value,
                f.discovered_at.isoformat(),
                f.remediated_at.isoformat() if f.remediated_at else None,
                f.remediation_guidance,
                f.sla_days,
                f.due_date.isoformat() if f.due_date else f.discovered_at.isoformat(),
                f.sla_status.value,
                f.composite_risk_score,
                f.days_open,
                f.days_remaining,
                f.compensating_controls,
                json.dumps(f.tags),
                now_iso,
            )
            for f in findings
        ]
        with self._connect() as conn:
            conn.executemany(sql, rows)
        return len(rows)

    def mark_remediated(
        self,
        finding_id: str,
        remediated_at: Optional[datetime] = None,
        compensating_controls: str = "",
    ) -> bool:
        """Mark a vulnerability as remediated and update SLA compliance state."""
        ts = remediated_at or utc_now()
        with self._connect() as conn:
            row = conn.execute(
                "SELECT discovered_at, due_date FROM vulnerabilities WHERE finding_id = ?",
                (finding_id,),
            ).fetchone()
            if not row:
                return False

            discovered = datetime.fromisoformat(row["discovered_at"])
            due = datetime.fromisoformat(row["due_date"])
            days_open = max(0, (ts - discovered).days)
            days_remaining = (due - ts).days
            status = SLAStatus.REMEDIATED_ON_TIME if ts <= due else SLAStatus.REMEDIATED_LATE

            conn.execute(
                """
                UPDATE vulnerabilities
                SET remediated_at = ?,
                    sla_status = ?,
                    days_open = ?,
                    days_remaining = ?,
                    compensating_controls = CASE
                        WHEN ? != '' THEN ? ELSE compensating_controls
                    END,
                    updated_at = ?
                WHERE finding_id = ?
                """,
                (
                    ts.isoformat(),
                    status.value,
                    days_open,
                    days_remaining,
                    compensating_controls,
                    compensating_controls,
                    utc_now().isoformat(),
                    finding_id,
                ),
            )
        return True

    def list_findings(self, owner_team: Optional[str] = None) -> list[VulnerabilityFinding]:
        """Fetch all stored vulnerability findings ordered by composite risk descending."""
        query = "SELECT * FROM vulnerabilities"
        params: tuple[str, ...] = ()
        if owner_team:
            query += " WHERE owner_team = ?"
            params = (owner_team,)
        query += " ORDER BY composite_risk_score DESC, cvss_score DESC"

        with self._connect() as conn:
            rows = conn.execute(query, params).fetchall()

        results: list[VulnerabilityFinding] = []
        for r in rows:
            results.append(
                VulnerabilityFinding(
                    finding_id=r["finding_id"],
                    cve_id=r["cve_id"],
                    title=r["title"],
                    asset_host=r["asset_host"],
                    asset_ip=r["asset_ip"],
                    asset_criticality=r["asset_criticality"],
                    owner_team=r["owner_team"],
                    source_scanner=r["source_scanner"],
                    cvss_score=float(r["cvss_score"]),
                    severity=Severity(r["severity"]),
                    epss_score=float(r["epss_score"]),
                    epss_percentile=float(r["epss_percentile"]),
                    stride_category=STRIDECategory(r["stride_category"]),
                    discovered_at=datetime.fromisoformat(r["discovered_at"]),
                    remediated_at=datetime.fromisoformat(r["remediated_at"]) if r["remediated_at"] else None,
                    remediation_guidance=r["remediation_guidance"],
                    sla_days=int(r["sla_days"]),
                    due_date=datetime.fromisoformat(r["due_date"]),
                    sla_status=SLAStatus(r["sla_status"]),
                    composite_risk_score=float(r["composite_risk_score"]),
                    days_open=int(r["days_open"]),
                    days_remaining=int(r["days_remaining"]),
                    compensating_controls=r["compensating_controls"],
                    tags=json.loads(r["tags_json"] or "[]"),
                )
            )
        return results
