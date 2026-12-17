"""SQLite ledger persistence and analytical view querying for M&A integration audits."""
from __future__ import annotations

from pathlib import Path
import sqlite3
from typing import Any

from ma_ledger.models import Asset, AuditReport, IntegrationLink

DEFAULT_SCHEMA_PATH = Path(__file__).resolve().parents[2] / "data" / "ma_ledger_schema.sql"


def export_audit_to_sqlite(
    db_path: Path,
    assets: tuple[Asset, ...],
    links: tuple[IntegrationLink, ...],
    report: AuditReport,
    schema_path: Path | None = None,
) -> Path:
    """Create and populate a SQLite database with assets, links, findings, and views."""
    schema_file = schema_path if schema_path is not None else DEFAULT_SCHEMA_PATH
    if not schema_file.exists():
        raise ValueError(f"Schema SQL file not found: {schema_file}")

    db_path.parent.mkdir(parents=True, exist_ok=True)
    if db_path.exists():
        db_path.unlink()

    conn = sqlite3.connect(str(db_path))
    try:
        conn.executescript(schema_file.read_text(encoding="utf-8"))
        conn.executemany(
            """
            INSERT INTO assets (
                asset_id, org, name, zone, regulated_scopes,
                internet_facing, mfa_enforced, privileged_tier,
                legacy_auth_enabled, criticality, baseline_risk_score
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    a.asset_id,
                    a.org,
                    a.name,
                    a.zone,
                    ",".join(a.regulated_scopes),
                    int(a.internet_facing),
                    int(a.mfa_enforced),
                    a.privileged_tier,
                    int(a.legacy_auth_enabled),
                    a.criticality,
                    a.baseline_risk_score,
                )
                for a in assets
            ],
        )
        conn.executemany(
            """
            INSERT INTO integration_links (
                link_id, source_id, target_id, phase, link_type, direction,
                authenticated, mfa_gated, segmentation_enforced, description
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    lnk.link_id,
                    lnk.source_id,
                    lnk.target_id,
                    lnk.phase,
                    lnk.link_type,
                    lnk.direction,
                    int(lnk.authenticated),
                    int(lnk.mfa_gated),
                    int(lnk.segmentation_enforced),
                    lnk.description,
                )
                for lnk in links
            ],
        )
        conn.executemany(
            """
            INSERT INTO scope_bleed_findings (
                asset_id, org, bleed_scope, via_phase, hop_count, shortest_path, link_ids
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    f.asset_id,
                    f.org,
                    f.bleed_scope,
                    f.via_phase,
                    f.hop_count,
                    " -> ".join(f.shortest_path),
                    ",".join(f.link_ids),
                )
                for f in report.scope_bleed_findings
            ],
        )
        conn.executemany(
            """
            INSERT INTO transitive_paths (
                path_id, phase, hazard_type, entry_asset_id, target_asset_id,
                regulated_scope, hop_count, risk_score, hops, link_ids, remediation
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            [
                (
                    p.path_id,
                    p.phase,
                    p.hazard_type,
                    p.entry_asset_id,
                    p.target_asset_id,
                    p.regulated_scope,
                    p.hop_count,
                    p.risk_score,
                    " -> ".join(p.hops),
                    ",".join(p.link_ids),
                    p.remediation,
                )
                for p in report.transitive_paths
            ],
        )
        summary = report.phase_summaries[report.phase_cutoff]
        conn.execute(
            """
            INSERT INTO audit_runs (
                phase_cutoff, total_assets, active_links, scope_bleed_assets,
                ephi_bleed_count, cde_bleed_count, priv_esc_paths,
                internet_crown_jewel_paths, gate_passed
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                report.phase_cutoff,
                summary.total_assets,
                summary.active_links,
                summary.scope_bleed_assets,
                summary.ephi_bleed_count,
                summary.cde_bleed_count,
                summary.priv_esc_paths,
                summary.internet_crown_jewel_paths,
                int(summary.gate_passed),
            ),
        )
        conn.commit()
    finally:
        conn.close()
    return db_path


def query_view(db_path: Path, view_name: str) -> list[dict[str, Any]]:
    """Query one of the three analytical SQLite views as a list of dictionaries."""
    allowed = {
        "v_scope_bleed_by_phase",
        "v_cross_org_attack_paths",
        "v_high_risk_integration_links",
    }
    if view_name not in allowed:
        raise ValueError(f"Unknown analytical view: {view_name}")

    conn = sqlite3.connect(str(db_path))
    conn.row_factory = sqlite3.Row
    try:
        rows = conn.execute(f"SELECT * FROM {view_name}").fetchall()
        return [dict(row) for row in rows]
    finally:
        conn.close()
