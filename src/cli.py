"""CLI entrypoint for Enterprise Vulnerability Lifecycle & SLA Remediation Tracker."""

from __future__ import annotations

import argparse
import json
from pathlib import Path

from src.database import VulnerabilityRepository
from src.epss_client import EPSSClient
from src.exporter import export_executive_excel, export_powerbi_star_schema
from src.notifier import dispatch_notifications
from src.parsers import parse_nessus_csv, parse_nvd_json
from src.sla_engine import SLAEngine


def run_ingest(args: argparse.Namespace) -> None:
    """Ingest Nessus CSV and/or NVD JSON feeds, enrich with EPSS, evaluate SLAs, and store in SQLite."""
    findings = []
    if args.nessus:
        findings.extend(parse_nessus_csv(args.nessus))
    if args.nvd:
        findings.extend(parse_nvd_json(args.nvd))

    if not findings:
        print("No actionable findings parsed. Provide --nessus and/or --nvd input files.")
        return

    epss = EPSSClient(cache_path=args.epss_cache)
    epss.enrich_findings(findings, allow_network=not args.offline)

    engine = SLAEngine()
    evaluated = engine.evaluate_all(findings)

    repo = VulnerabilityRepository(db_path=args.db)
    count = repo.upsert_findings(evaluated)
    print(f"[+] Ingested & evaluated {count} findings into {args.db}")


def run_report(args: argparse.Namespace) -> None:
    """Re-evaluate open SLAs and export Power BI star-schema CSVs and Executive Excel workbook."""
    repo = VulnerabilityRepository(db_path=args.db)
    findings = repo.list_findings()
    if not findings:
        print("Database is empty. Run 'ingest' or 'demo' first.")
        return

    engine = SLAEngine()
    findings = engine.evaluate_all(findings)
    repo.upsert_findings(findings)

    pbi_files = export_powerbi_star_schema(findings, output_dir=args.powerbi_dir)
    excel_path = export_executive_excel(findings, output_path=args.excel_out)
    summary = engine.summarize_portfolio(findings)

    print("=== Executive SLA & Risk Summary ===")
    print(json.dumps(summary, indent=2))
    print(f"[+] Power BI star-schema CSVs exported to: {Path(args.powerbi_dir)}")
    for name, path in pbi_files.items():
        print(f"    - {name}: {path}")
    print(f"[+] Executive Excel report exported to: {excel_path}")


def run_notify(args: argparse.Namespace) -> None:
    """Generate SLA escalation alerts for breached or at-risk findings."""
    repo = VulnerabilityRepository(db_path=args.db)
    findings = SLAEngine().evaluate_all(repo.list_findings())
    payloads = dispatch_notifications(
        findings,
        webhook_url=args.webhook_url,
        dry_run_output=args.preview_out,
    )
    print(f"[+] Generated {len(payloads)} team escalation alert(s) -> {args.preview_out}")


def run_mark_remediated(args: argparse.Namespace) -> None:
    """Mark a finding ID as remediated with optional compensating controls."""
    repo = VulnerabilityRepository(db_path=args.db)
    updated = repo.mark_remediated(
        finding_id=args.finding_id,
        compensating_controls=args.compensating_controls or "",
    )
    if updated:
        print(f"[+] Marked finding {args.finding_id} as remediated.")
    else:
        print(f"[!] Finding ID not found: {args.finding_id}")


def run_demo(args: argparse.Namespace) -> None:
    """Execute full end-to-end pipeline using included Nessus and NVD sample datasets."""
    root = Path(__file__).resolve().parent.parent
    nessus_sample = root / "data" / "samples" / "nessus_enterprise_scan.csv"
    nvd_sample = root / "data" / "samples" / "nvd_feed_sample.json"

    ingest_ns = argparse.Namespace(
        nessus=str(nessus_sample),
        nvd=str(nvd_sample),
        db=args.db,
        epss_cache=args.epss_cache,
        offline=args.offline,
    )
    run_ingest(ingest_ns)

    report_ns = argparse.Namespace(
        db=args.db,
        powerbi_dir=args.powerbi_dir,
        excel_out=args.excel_out,
    )
    run_report(report_ns)

    notify_ns = argparse.Namespace(
        db=args.db,
        webhook_url=None,
        preview_out=args.preview_out,
    )
    run_notify(notify_ns)


def build_parser() -> argparse.ArgumentParser:
    """Build CLI argument parser."""
    parser = argparse.ArgumentParser(
        description="Enterprise Vulnerability Lifecycle & SLA Remediation Tracker"
    )
    parser.add_argument("--db", default="data/vuln_sla_tracker.db", help="SQLite database path")
    parser.add_argument("--epss-cache", default="data/epss_cache.json", help="EPSS local cache JSON path")

    sub = parser.add_subparsers(dest="command", required=True)

    p_ingest = sub.add_parser("ingest", help="Ingest Nessus CSV / NVD JSON feeds")
    p_ingest.add_argument("--nessus", help="Path to Nessus CSV export")
    p_ingest.add_argument("--nvd", help="Path to NVD JSON 2.0 feed")
    p_ingest.add_argument("--offline", action="store_true", help="Skip live FIRST.org EPSS API lookup")
    p_ingest.set_defaults(func=run_ingest)

    p_report = sub.add_parser("report", help="Generate Power BI CSVs and Excel executive report")
    p_report.add_argument("--powerbi-dir", default="exports/powerbi", help="Power BI CSV output directory")
    p_report.add_argument("--excel-out", default="exports/executive_vuln_sla_report.xlsx", help="Excel output file")
    p_report.set_defaults(func=run_report)

    p_notify = sub.add_parser("notify", help="Generate or send SLA escalation webhooks")
    p_notify.add_argument("--webhook-url", default=None, help="Validated HTTPS Slack/Teams webhook URL")
    p_notify.add_argument("--preview-out", default="exports/sla_notifications_preview.json", help="Dry-run JSON path")
    p_notify.set_defaults(func=run_notify)

    p_rem = sub.add_parser("mark-remediated", help="Mark a vulnerability finding as remediated")
    p_rem.add_argument("finding_id", help="Finding ID hash")
    p_rem.add_argument("--compensating-controls", default="", help="Documented compensating controls")
    p_rem.set_defaults(func=run_mark_remediated)

    p_demo = sub.add_parser("demo", help="Run full pipeline on sample Nessus + NVD enterprise data")
    p_demo.add_argument("--offline", action="store_true", help="Skip live FIRST.org EPSS API lookup")
    p_demo.add_argument("--powerbi-dir", default="exports/powerbi", help="Power BI CSV output directory")
    p_demo.add_argument("--excel-out", default="exports/executive_vuln_sla_report.xlsx", help="Excel output file")
    p_demo.add_argument("--preview-out", default="exports/sla_notifications_preview.json", help="Notification preview JSON")
    p_demo.set_defaults(func=run_demo)

    return parser


def main() -> None:
    parser = build_parser()
    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
