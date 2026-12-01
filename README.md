# Enterprise Vulnerability Lifecycle & SLA Remediation Tracker

An enterprise-focused vulnerability management, SLA governance, and risk prioritization pipeline built with **Python, CVSS v3.1, live FIRST.org EPSS telemetry, SQLite, STRIDE classification, and Power BI / Executive Excel reporting**.

Designed to bridge the operational gap between raw vulnerability scanning (Nessus / NVD) and cross-functional remediation governance (SLA enforcement, MTTR metrics, breach forecasting, and stakeholder escalation).

---

## Architecture

```
Nessus CSV / NVD JSON 2.0
        │
        ▼
  [Ingestion & Normalization] ──► Deterministic SHA-256 Finding ID + STRIDE Classification
        │
        ▼
  [FIRST.org EPSS Enrichment] ──► Live Exploit Probability + Local Cache Fallback
        │
        ▼
  [Enterprise SLA Engine]     ──► 15/30/60/90-Day SLA Windows + EPSS Escalation + Composite Risk
        │
        ▼
  [SQLite Persistence]        ──► Idempotent Lifecycle Tracking + Compensating Controls
        │
        ├──► Power BI Star-Schema CSVs (fact_vulnerabilities, dim_assets, dim_teams, sla_summary_kpis)
        ├──► Executive Excel Report (.xlsx)
        ├──► Streamlit Executive Dashboard (MTTR, Breach Forecast, Team Compliance)
        └──► Webhook Escalation Alerts (Slack/Teams JSON payloads with remediation & negotiation notes)
```

---

## Key Capabilities

- **Multi-Source Ingestion**: Parses Nessus CSV exports and NVD JSON 2.0 feeds with deterministic finding IDs so repeated scans update findings idempotently without losing remediation history.
- **EPSS + CVSS v3.1 Composite Risk Scoring**: Queries the FIRST.org EPSS API (`https://api.first.org/data/v1/epss`) to prioritize vulnerabilities by real-world exploitation likelihood alongside CVSS v3.1 and asset criticality (`Tier-0` to `Low`).
- **Automated SLA Governance**:
  - **Critical**: `15 days`
  - **High**: `30 days` *(auto-escalated to 15 days when EPSS >= 0.50)*
  - **Medium**: `60 days`
  - **Low**: `90 days`
- **Executive Metrics & Forecasting**: Computes Mean Time to Remediate (**MTTR**), 7-day / 14-day **SLA breach forecasts**, and **team patch compliance percentages**.
- **Power BI Ready Output**: Exports a normalized star schema (`exports/powerbi/`) ready for Power BI Desktop relationships, plus an auto-formatted Excel executive workbook.
- **Stakeholder Negotiation Support**: Generates actionable team escalation payloads that include remediation steps and prompts to record compensating controls (WAF rules, ACLs, service isolation) when production downtime blocks immediate patching.

---

## Quick Start

### 1. Install Dependencies
```bash
pip install -r requirements.txt
```

### 2. Run Full End-to-End Demo Pipeline
```bash
python -m src.cli demo
```
*(Add `--offline` if running in an air-gapped environment without internet access to `api.first.org`.)*

This populates `data/vuln_sla_tracker.db` from the included enterprise Nessus & NVD samples and generates:
- `exports/powerbi/*.csv`
- `exports/executive_vuln_sla_report.xlsx`
- `exports/sla_notifications_preview.json`

### 3. Launch Interactive Executive Dashboard
```bash
streamlit run dashboard.py
```

### 4. Standard CLI Operations
```bash
# Ingest custom Nessus CSV or NVD JSON
python -m src.cli ingest --nessus path/to/scan.csv --nvd path/to/nvd.json

# Generate Power BI & Excel reports
python -m src.cli report

# Mark a finding as remediated with compensating controls
python -m src.cli mark-remediated <finding_id> --compensating-controls "WAF virtual patch + strict egress ACL"

# Run automated test suite
pytest -v
```

---

## Power BI Integration Guide

1. Open **Power BI Desktop** -> **Get Data** -> **Text/CSV**.
2. Load the four exported files from `exports/powerbi/`:
   - `fact_vulnerabilities.csv`
   - `dim_assets.csv`
   - `dim_teams.csv`
   - `sla_summary_kpis.csv`
3. Link `fact_vulnerabilities[AssetHost]` -> `dim_assets[AssetHost]` (`Many-to-One`) and `fact_vulnerabilities[OwnerTeam]` -> `dim_teams[OwnerTeam]` (`Many-to-One`).
4. Build visuals for **MTTR by Severity**, **Team SLA Compliance %**, **7/14-Day Breach Forecast**, and **CVSS vs. EPSS Scatter Prioritization**.
