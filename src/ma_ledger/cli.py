"""Command-line interface for M&A security integration auditing and strict CI gating."""
from __future__ import annotations

import argparse
from dataclasses import asdict
import json
from pathlib import Path
import sys

from ma_ledger.adapter import load_corpus
from ma_ledger.config import DEFAULT_POLICY_PATH, load_policy
from ma_ledger.engine import run_integration_audit
from ma_ledger.fixtures import DEFAULT_CORPUS_PATH
from ma_ledger.models import AuditReport, VALID_PHASES
from ma_ledger.store import export_audit_to_sqlite


def format_phase_comparison(report: AuditReport) -> str:
    """Format a compact terminal table comparing standalone baseline vs phased integration."""
    lines = [
        "M&A Security Integration Ledger: Standalone vs Phased Integration Exposure",
        "=" * 84,
        (
            f"{'Phase':<10} | {'Links':>5} | {'Bleed':>5} | {'ePHI':>4} | "
            f"{'CDE':>4} | {'PrivEsc':>7} | {'Inet->CJ':>8} | {'SIEM FP':>7} | {'Gate':<4}"
        ),
        "-" * 84,
    ]
    for phase in VALID_PHASES:
        s = report.phase_summaries[phase]
        gate = "PASS" if s.gate_passed else "FAIL"
        lines.append(
            f"{phase:<10} | {s.active_links:>5} | {s.scope_bleed_assets:>5} | "
            f"{s.ephi_bleed_count:>4} | {s.cde_bleed_count:>4} | "
            f"{s.priv_esc_paths:>7} | {s.internet_crown_jewel_paths:>8} | "
            f"{s.readonly_telemetry_bleed_assets:>7} | {gate:<4}"
        )
    lines.append("=" * 84)
    return "\n".join(lines)


def serialize_report(report: AuditReport) -> dict[str, object]:
    """Convert AuditReport to a JSON-serializable dictionary."""
    return {
        "phase_cutoff": report.phase_cutoff,
        "total_assets": report.total_assets,
        "active_links": report.active_links,
        "gate_passed": report.gate_passed,
        "policy_violations": list(report.policy_violations),
        "phase_summaries": {
            phase: asdict(summary) for phase, summary in report.phase_summaries.items()
        },
        "scope_bleed_findings": [asdict(item) for item in report.scope_bleed_findings],
        "transitive_paths": [asdict(item) for item in report.transitive_paths],
    }


def build_parser() -> argparse.ArgumentParser:
    """Construct the ma-ledger CLI argument parser."""
    parser = argparse.ArgumentParser(
        prog="ma-ledger",
        description="Audit M&A Day-1/Day-30/Day-90 transitive attack paths and scope bleed.",
    )
    sub = parser.add_subparsers(dest="command", required=True)
    audit = sub.add_parser("audit", help="Run M&A security integration audit")
    audit.add_argument(
        "--corpus",
        type=Path,
        default=DEFAULT_CORPUS_PATH,
        help="Path to M&A corpus JSON file",
    )
    audit.add_argument(
        "--policy",
        type=Path,
        default=DEFAULT_POLICY_PATH,
        help="Path to policy JSON file",
    )
    audit.add_argument(
        "--phase",
        choices=VALID_PHASES,
        default="day_90",
        help="Integration phase cutoff (default: day_90)",
    )
    audit.add_argument(
        "--compare",
        action="store_true",
        help="Print standalone baseline vs Day-1/Day-30/Day-90 comparison table",
    )
    audit.add_argument(
        "--strict",
        action="store_true",
        help="Exit 1 if policy thresholds are exceeded",
    )
    audit.add_argument(
        "--export-db",
        type=Path,
        default=None,
        help="Export assets, links, and findings to SQLite database",
    )
    audit.add_argument(
        "--export-json",
        type=Path,
        default=None,
        help="Export structured audit report to JSON file",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """CLI entrypoint returning 0 on pass, 1 on strict gate failure, 2 on input error."""
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        policy = load_policy(args.policy)
        assets, links = load_corpus(args.corpus)
    except ValueError as exc:
        print(f"INPUT ERROR: {exc}", file=sys.stderr)
        return 2

    report = run_integration_audit(assets, links, policy, phase_cutoff=args.phase)

    if args.compare:
        print(format_phase_comparison(report))
    else:
        summary = report.phase_summaries[args.phase]
        print(
            f"Phase={args.phase} | Assets={summary.total_assets} | Links={summary.active_links} | "
            f"Bleed={summary.scope_bleed_assets} (ePHI={summary.ephi_bleed_count}, "
            f"CDE={summary.cde_bleed_count}) | PrivEsc={summary.priv_esc_paths} | "
            f"Inet->CJ={summary.internet_crown_jewel_paths} | "
            f"Gate={'PASS' if report.gate_passed else 'FAIL'}"
        )

    if report.policy_violations:
        for violation in report.policy_violations:
            print(f"POLICY VIOLATION: {violation}")

    if args.export_db is not None:
        export_audit_to_sqlite(args.export_db, assets, links, report)
        print(f"Exported SQLite ledger to {args.export_db}")

    if args.export_json is not None:
        args.export_json.parent.mkdir(parents=True, exist_ok=True)
        args.export_json.write_text(
            json.dumps(serialize_report(report), indent=2) + "\n",
            encoding="utf-8",
        )
        print(f"Exported JSON report to {args.export_json}")

    if args.strict and not report.gate_passed:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
