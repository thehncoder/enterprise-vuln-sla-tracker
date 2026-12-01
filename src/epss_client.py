"""Live FIRST.org EPSS enrichment client with local cache and graceful offline fallback."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Sequence

import requests

from src.models import VulnerabilityFinding

EPSS_API_URL = "https://api.first.org/data/v1/epss"
_CVE_PATTERN = re.compile(r"^CVE-\d{4}-\d{4,}$", re.IGNORECASE)


class EPSSClient:
    """Fetches Exploit Prediction Scoring System (EPSS) probabilities for CVEs."""

    def __init__(self, cache_path: str | Path = "data/epss_cache.json", timeout_seconds: int = 8) -> None:
        self.cache_path = Path(cache_path)
        self.timeout_seconds = timeout_seconds
        self._cache: dict[str, tuple[float, float]] = self._load_cache()

    def _load_cache(self) -> dict[str, tuple[float, float]]:
        if not self.cache_path.exists():
            return {}
        try:
            raw = json.loads(self.cache_path.read_text(encoding="utf-8"))
            return {k: (float(v[0]), float(v[1])) for k, v in raw.items()}
        except (OSError, ValueError, TypeError):
            return {}

    def _save_cache(self) -> None:
        self.cache_path.parent.mkdir(parents=True, exist_ok=True)
        serializable = {k: [v[0], v[1]] for k, v in self._cache.items()}
        self.cache_path.write_text(json.dumps(serializable, indent=2), encoding="utf-8")

    def fetch_scores(self, cve_ids: Sequence[str], allow_network: bool = True) -> dict[str, tuple[float, float]]:
        """Return {CVE_ID: (epss, percentile)} using cache first, then FIRST.org API."""
        valid_cves = sorted({c.upper() for c in cve_ids if _CVE_PATTERN.match(c or "")})
        missing = [c for c in valid_cves if c not in self._cache]

        if missing and allow_network:
            for idx in range(0, len(missing), 100):
                batch = missing[idx : idx + 100]
                try:
                    resp = requests.get(
                        EPSS_API_URL,
                        params={"cve": ",".join(batch)},
                        timeout=self.timeout_seconds,
                    )
                    resp.raise_for_status()
                    for item in resp.json().get("data", []):
                        cve = str(item.get("cve", "")).upper()
                        epss = float(item.get("epss", 0.0))
                        percentile = float(item.get("percentile", 0.0))
                        if cve:
                            self._cache[cve] = (round(epss, 5), round(percentile, 5))
                except (requests.RequestException, ValueError, KeyError):
                    # Preserve graceful offline operation without failing the ingestion pipeline.
                    break
            self._save_cache()

        return {c: self._cache.get(c, (0.0, 0.0)) for c in valid_cves}

    def enrich_findings(self, findings: list[VulnerabilityFinding], allow_network: bool = True) -> list[VulnerabilityFinding]:
        """Populate epss_score and epss_percentile across a list of findings."""
        scores = self.fetch_scores([f.cve_id for f in findings], allow_network=allow_network)
        for finding in findings:
            epss, percentile = scores.get(finding.cve_id.upper(), (0.0, 0.0))
            if epss > 0.0 or finding.epss_score == 0.0:
                finding.epss_score = epss
                finding.epss_percentile = percentile
        return findings
