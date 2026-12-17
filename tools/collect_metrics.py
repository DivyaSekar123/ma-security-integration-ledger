"""Aggregate coverage and experiment receipts into docs/metrics.json with README anchors."""
from __future__ import annotations

import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent


def main() -> int:
    cov = json.loads((ROOT / "coverage.json").read_text(encoding="utf-8"))
    exp1 = json.loads(
        (ROOT / "docs/experiments/exp1_phased_exposure_growth.json").read_text(encoding="utf-8")
    )
    exp2 = json.loads(
        (ROOT / "docs/experiments/exp2_posture_and_v010_war_story.json").read_text(
            encoding="utf-8"
        )
    )
    exp3 = json.loads(
        (ROOT / "docs/experiments/exp3_hop_depth_sensitivity.json").read_text(encoding="utf-8")
    )
    exp4 = json.loads(
        (ROOT / "docs/experiments/exp4_link_chokepoint_ranking.json").read_text(encoding="utf-8")
    )

    phases = {row["phase"]: row for row in exp1["phases"]}
    day1 = phases["day_1"]
    day30 = phases["day_30"]
    day90 = phases["day_90"]
    hops = {row["max_hop_depth"]: row for row in exp3["hop_sweep"]}
    top = exp4["top_chokepoint"]

    metrics = {
        "repository": "ma-security-integration-ledger",
        "tests_run": cov["tests_run"],
        "line_coverage_pct": cov["line_coverage_pct"],
        "total_assets": exp1["total_assets"],
        "acquirer_assets": exp1["acquirer_assets"],
        "target_assets": exp1["target_assets"],
        "non_enclave_assets": exp1["non_enclave_assets"],
        "baseline_links": exp1["baseline_links"],
        "proposed_integration_links": exp1["proposed_integration_links"],
        "total_links": exp1["baseline_links"] + exp1["proposed_integration_links"],
        "day1_priv_esc_paths": day1["priv_esc_paths"],
        "day1_inet_cj_paths": day1["internet_crown_jewel_paths"],
        "day30_scope_bleed_assets": day30["scope_bleed_assets"],
        "day90_scope_bleed_assets": day90["scope_bleed_assets"],
        "day90_bleed_rate_pct": day90["non_enclave_bleed_rate_pct"],
        "day90_ephi_bleed_count": day90["ephi_bleed_count"],
        "day90_cde_bleed_count": day90["cde_bleed_count"],
        "day90_priv_esc_paths": day90["priv_esc_paths"],
        "day90_inet_cj_paths": day90["internet_crown_jewel_paths"],
        "day90_total_attack_paths": day90["total_transitive_paths"],
        "asset_resolution_floor_pct": exp1["asset_resolution_floor_pct"],
        "non_enclave_resolution_floor_pct": exp1["non_enclave_resolution_floor_pct"],
        "siem_ops_asset_pool": exp2["siem_ops_asset_pool"],
        "siem_resolution_floor_pct": exp2["siem_resolution_floor_pct"],
        "v010_naive_bleed_assets": (
            exp2["v010_false_positive_bleed_delta"] + day90["scope_bleed_assets"]
        ),
        "v010_false_positive_bleed_delta": exp2["v010_false_positive_bleed_delta"],
        "v010_siem_fp_assets": exp2["v010_siem_fp_assets"],
        "directed_siem_fp_assets": exp2["directed_siem_fp_assets"],
        "zero_trust_blocked_links": exp2["zero_trust_blocked_links"],
        "hop1_bleed_assets": hops[1]["scope_bleed_assets"],
        "hop1_total_paths": hops[1]["total_transitive_paths"],
        "hop5_bleed_assets": hops[5]["scope_bleed_assets"],
        "hop5_total_paths": hops[5]["total_transitive_paths"],
        "top_chokepoint_link_id": top["link_id"],
        "top_chokepoint_exposures": top["total_exposures_enabled"],
        "hazardous_links_count": exp4["hazardous_links_count"],
        "readme_anchors": [
            f"{exp1['total_assets']} enterprise assets",
            f"{exp1['proposed_integration_links']} proposed integration links",
            f"{day90['scope_bleed_assets']} non-enclave assets",
            f"{day90['non_enclave_bleed_rate_pct']}% of non-enclave estate",
            f"{day90['ephi_bleed_count']} ePHI bleed",
            f"{day90['cde_bleed_count']} CDE bleed",
            f"{day90['priv_esc_paths']} shared-trust privilege-escalation paths",
            f"{day90['internet_crown_jewel_paths']} internet-to-crown-jewel paths",
            f"{exp2['v010_siem_fp_assets']}/{exp2['siem_ops_asset_pool']} benign SIEM assets",
            f"+{exp2['v010_false_positive_bleed_delta']} false-positive bleed assets",
            f"{exp2['zero_trust_blocked_links']} unsafe links blocked",
            f"{exp1['non_enclave_resolution_floor_pct']}% non-enclave resolution floor",
            f"{exp2['siem_resolution_floor_pct']}% SIEM FP floor",
            f"{top['link_id']} ({top['total_exposures_enabled']} exposures)",
            f"{cov['tests_run']} tests",
            f"{cov['line_coverage_pct']}% line coverage",
        ],
    }

    out = ROOT / "docs" / "metrics.json"
    out.write_text(json.dumps(metrics, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out} with {len(metrics['readme_anchors'])} README anchors.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
