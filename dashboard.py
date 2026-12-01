"""Interactive Executive Dashboard for Vulnerability Lifecycle & SLA Tracking."""

from __future__ import annotations

import pandas as pd
import streamlit as st

from src.database import VulnerabilityRepository
from src.exporter import findings_to_dataframe
from src.sla_engine import SLAEngine

st.set_page_config(
    page_title="Enterprise Vulnerability SLA Tracker",
    page_icon="🛡️",
    layout="wide",
)

st.title("Enterprise Vulnerability Lifecycle & SLA Remediation Dashboard")
st.caption("CVSS v3.1 + Live EPSS Prioritization | 15/30/60/90-Day SLA Governance | MTTR & Breach Forecasting")

db_path = st.sidebar.text_input("SQLite Database Path", value="data/vuln_sla_tracker.db")
repo = VulnerabilityRepository(db_path=db_path)
findings = SLAEngine().evaluate_all(repo.list_findings())

if not findings:
    st.warning("No findings in database yet. Run `python -m src.cli demo` from the project root to populate sample enterprise data.")
    st.stop()

df = findings_to_dataframe(findings)
summary = SLAEngine.summarize_portfolio(findings)

# Team Filter
teams = ["All Teams"] + sorted(df["OwnerTeam"].unique().tolist())
selected_team = st.sidebar.selectbox("Filter by Owner Team", teams)
if selected_team != "All Teams":
    filtered_findings = [f for f in findings if f.owner_team == selected_team]
    df_view = df[df["OwnerTeam"] == selected_team]
    summary_view = SLAEngine.summarize_portfolio(filtered_findings)
else:
    df_view = df
    summary_view = summary

# Top KPI Cards
col1, col2, col3, col4, col5 = st.columns(5)
col1.metric("Open Findings", summary_view["open_findings"], f"{summary_view['total_findings']} total")
col2.metric("SLA Breached", summary_view["breached_findings"], delta_color="inverse")
col3.metric("Breach Forecast (7d / 14d)", f"{summary_view['forecast_breach_7d']} / {summary_view['forecast_breach_14d']}")
col4.metric("SLA Compliance", f"{summary_view['overall_sla_compliance_pct']}%")
col5.metric("Overall MTTR", f"{summary_view['mttr_days_overall']} days")

st.divider()

left, right = st.columns(2)
with left:
    st.subheader("Team Patch Compliance (%) & Open Backlog")
    team_rows = [
        {
            "OwnerTeam": t,
            "Compliance (%)": stats["compliance_pct"],
            "Open": stats["open"],
            "Breached": stats["breached"],
            "MTTR (Days)": stats["mttr_days"],
        }
        for t, stats in summary["team_compliance"].items()
    ]
    team_df = pd.DataFrame(team_rows).set_index("OwnerTeam")
    st.bar_chart(team_df["Compliance (%)"])
    st.dataframe(team_df, use_container_width=True)

with right:
    st.subheader("SLA Status & STRIDE Risk Distribution")
    status_counts = df_view["SLA_Status"].value_counts()
    st.bar_chart(status_counts)
    stride_counts = df_view["STRIDE_Category"].value_counts()
    st.bar_chart(stride_counts)

st.divider()
st.subheader("Prioritized Remediation Queue (Ranked by Composite CVSS + EPSS Risk)")
display_cols = [
    "FindingID",
    "CVE_ID",
    "Title",
    "AssetHost",
    "OwnerTeam",
    "Severity",
    "CVSS_v3",
    "EPSS_Probability",
    "CompositeRiskScore",
    "SLA_Status",
    "DaysRemaining",
    "STRIDE_Category",
]
st.dataframe(df_view[display_cols], use_container_width=True)
