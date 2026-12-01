"""Power BI star-schema CSV and Executive Excel report exporter."""

from __future__ import annotations

from pathlib import Path

import pandas as pd

from src.models import SLAStatus, VulnerabilityFinding
from src.sla_engine import SLAEngine


def findings_to_dataframe(findings: list[VulnerabilityFinding]) -> pd.DataFrame:
    """Convert vulnerability findings into a normalized analytical DataFrame."""
    records = [
        {
            "FindingID": f.finding_id,
            "CVE_ID": f.cve_id,
            "Title": f.title,
            "AssetHost": f.asset_host,
            "AssetIP": f.asset_ip,
            "AssetCriticality": f.asset_criticality,
            "OwnerTeam": f.owner_team,
            "Scanner": f.source_scanner,
            "CVSS_v3": f.cvss_score,
            "EPSS_Probability": f.epss_score,
            "EPSS_Percentile": f.epss_percentile,
            "CompositeRiskScore": f.composite_risk_score,
            "Severity": f.severity.value,
            "STRIDE_Category": f.stride_category.value,
            "DiscoveredAt": f.discovered_at.strftime("%Y-%m-%d"),
            "DueDate": f.due_date.strftime("%Y-%m-%d") if f.due_date else "",
            "RemediatedAt": f.remediated_at.strftime("%Y-%m-%d") if f.remediated_at else "",
            "SLA_Window_Days": f.sla_days,
            "DaysOpen": f.days_open,
            "DaysRemaining": f.days_remaining,
            "SLA_Status": f.sla_status.value,
            "CompensatingControls": f.compensating_controls,
            "RemediationGuidance": f.remediation_guidance,
        }
        for f in findings
    ]
    return pd.DataFrame(records)


def export_powerbi_star_schema(
    findings: list[VulnerabilityFinding],
    output_dir: str | Path = "exports/powerbi",
) -> dict[str, Path]:
    """Export normalized star-schema CSV tables ready for Power BI Desktop ingestion."""
    out = Path(output_dir)
    out.mkdir(parents=True, exist_ok=True)
    df = findings_to_dataframe(findings)
    summary = SLAEngine.summarize_portfolio(findings)

    fact_path = out / "fact_vulnerabilities.csv"
    assets_path = out / "dim_assets.csv"
    teams_path = out / "dim_teams.csv"
    kpi_path = out / "sla_summary_kpis.csv"

    df.to_csv(fact_path, index=False)

    if not df.empty:
        dim_assets = (
            df[["AssetHost", "AssetIP", "AssetCriticality", "OwnerTeam"]]
            .drop_duplicates()
            .sort_values("AssetHost")
        )
        dim_assets.to_csv(assets_path, index=False)
    else:
        pd.DataFrame(columns=["AssetHost", "AssetIP", "AssetCriticality", "OwnerTeam"]).to_csv(assets_path, index=False)

    team_rows = [
        {"OwnerTeam": team, **stats}
        for team, stats in summary.get("team_compliance", {}).items()
    ]
    pd.DataFrame(team_rows).to_csv(teams_path, index=False)

    kpi_rows = [
        {"Metric": "Total Findings", "Value": summary["total_findings"]},
        {"Metric": "Open Findings", "Value": summary["open_findings"]},
        {"Metric": "Remediated Findings", "Value": summary["remediated_findings"]},
        {"Metric": "SLA Breached (Open)", "Value": summary["breached_findings"]},
        {"Metric": "At Risk (<=5 Days)", "Value": summary["at_risk_findings"]},
        {"Metric": "7-Day Breach Forecast", "Value": summary["forecast_breach_7d"]},
        {"Metric": "14-Day Breach Forecast", "Value": summary["forecast_breach_14d"]},
        {"Metric": "Overall SLA Compliance (%)", "Value": summary["overall_sla_compliance_pct"]},
        {"Metric": "Overall MTTR (Days)", "Value": summary["mttr_days_overall"]},
    ]
    pd.DataFrame(kpi_rows).to_csv(kpi_path, index=False)

    return {
        "fact_vulnerabilities": fact_path,
        "dim_assets": assets_path,
        "dim_teams": teams_path,
        "sla_summary_kpis": kpi_path,
    }


def export_executive_excel(
    findings: list[VulnerabilityFinding],
    output_path: str | Path = "exports/executive_vuln_sla_report.xlsx",
) -> Path:
    """Create a multi-sheet executive Excel workbook with SLA tracking and team compliance."""
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    df = findings_to_dataframe(findings)
    summary = SLAEngine.summarize_portfolio(findings)

    kpi_df = pd.DataFrame(
        [
            {"Metric": "Total Findings", "Value": summary["total_findings"]},
            {"Metric": "Open Findings", "Value": summary["open_findings"]},
            {"Metric": "Remediated Findings", "Value": summary["remediated_findings"]},
            {"Metric": "SLA Breached (Open)", "Value": summary["breached_findings"]},
            {"Metric": "At Risk (<=5 Days)", "Value": summary["at_risk_findings"]},
            {"Metric": "Forecasted Breaches (Next 7 Days)", "Value": summary["forecast_breach_7d"]},
            {"Metric": "Forecasted Breaches (Next 14 Days)", "Value": summary["forecast_breach_14d"]},
            {"Metric": "Overall SLA Compliance (%)", "Value": summary["overall_sla_compliance_pct"]},
            {"Metric": "Overall Mean Time to Remediate (Days)", "Value": summary["mttr_days_overall"]},
        ]
    )

    team_df = pd.DataFrame(
        [{"OwnerTeam": team, **stats} for team, stats in summary.get("team_compliance", {}).items()]
    )

    action_df = (
        df[df["SLA_Status"].isin([SLAStatus.BREACHED.value, SLAStatus.AT_RISK.value])]
        if not df.empty
        else df
    )

    with pd.ExcelWriter(path, engine="xlsxwriter") as writer:
        kpi_df.to_excel(writer, sheet_name="Executive Summary", index=False)
        team_df.to_excel(writer, sheet_name="Team SLA Compliance", index=False)
        action_df.to_excel(writer, sheet_name="Breaches & At-Risk", index=False)
        df.to_excel(writer, sheet_name="All Findings", index=False)

        for sheet_name, frame in [
            ("Executive Summary", kpi_df),
            ("Team SLA Compliance", team_df),
            ("Breaches & At-Risk", action_df),
            ("All Findings", df),
        ]:
            worksheet = writer.sheets[sheet_name]
            for idx, col in enumerate(frame.columns):
                max_len = max([len(str(col))] + [len(str(val)) for val in frame[col].head(50)]) if not frame.empty else len(str(col))
                worksheet.set_column(idx, idx, min(max_len + 4, 48))

    return path
