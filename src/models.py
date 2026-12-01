"""Domain models for vulnerability lifecycle, SLA tracking, and STRIDE categorization."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import Enum
from typing import Optional


class Severity(str, Enum):
    """CVSS v3.1 qualitative severity rating scale."""

    CRITICAL = "Critical"
    HIGH = "High"
    MEDIUM = "Medium"
    LOW = "Low"
    INFO = "Info"

    @classmethod
    def from_cvss(cls, score: float) -> "Severity":
        """Map a CVSS v3.1 base score (0.0-10.0) to its qualitative severity."""
        if score >= 9.0:
            return cls.CRITICAL
        if score >= 7.0:
            return cls.HIGH
        if score >= 4.0:
            return cls.MEDIUM
        if score > 0.0:
            return cls.LOW
        return cls.INFO

    @classmethod
    def from_label(cls, label: str) -> "Severity":
        """Normalize raw scanner severity labels into standard Severity."""
        normalized = (label or "").strip().lower()
        mapping = {
            "critical": cls.CRITICAL,
            "crit": cls.CRITICAL,
            "high": cls.HIGH,
            "medium": cls.MEDIUM,
            "med": cls.MEDIUM,
            "moderate": cls.MEDIUM,
            "low": cls.LOW,
            "info": cls.INFO,
            "informational": cls.INFO,
            "none": cls.INFO,
        }
        return mapping.get(normalized, cls.MEDIUM)


class SLAStatus(str, Enum):
    """Operational SLA compliance state for an open or remediated finding."""

    REMEDIATED_ON_TIME = "Remediated (On Time)"
    REMEDIATED_LATE = "Remediated (After SLA)"
    BREACHED = "SLA Breached"
    AT_RISK = "At Risk (<=5 Days)"
    ON_TRACK = "On Track"


class STRIDECategory(str, Enum):
    """STRIDE threat classification for enterprise risk reporting."""

    SPOOFING = "Spoofing"
    TAMPERING = "Tampering"
    REPUDIATION = "Repudiation"
    INFO_DISCLOSURE = "Information Disclosure"
    DENIAL_OF_SERVICE = "Denial of Service"
    ELEVATION_OF_PRIVILEGE = "Elevation of Privilege"


@dataclass
class VulnerabilityFinding:
    """Normalized vulnerability record enriched with CVSS, EPSS, STRIDE, and SLA metadata."""

    finding_id: str
    cve_id: str
    title: str
    asset_host: str
    asset_ip: str
    asset_criticality: str
    owner_team: str
    source_scanner: str
    cvss_score: float
    severity: Severity
    discovered_at: datetime
    epss_score: float = 0.0
    epss_percentile: float = 0.0
    stride_category: STRIDECategory = STRIDECategory.ELEVATION_OF_PRIVILEGE
    remediated_at: Optional[datetime] = None
    remediation_guidance: str = ""
    sla_days: int = 30
    due_date: Optional[datetime] = None
    sla_status: SLAStatus = SLAStatus.ON_TRACK
    composite_risk_score: float = 0.0
    days_open: int = 0
    days_remaining: int = 0
    compensating_controls: str = ""
    tags: list[str] = field(default_factory=list)


def utc_now() -> datetime:
    """Return timezone-aware UTC timestamp."""
    return datetime.now(timezone.utc)
