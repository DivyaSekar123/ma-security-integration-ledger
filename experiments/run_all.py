"""Run all four deterministic M&A security integration experiments and write JSON receipts."""
from __future__ import annotations

from dataclasses import asdict
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from ma_ledger.adapter import load_corpus  # noqa: E402
from ma_ledger.config import DEFAULT_POLICY_PATH, LedgerPolicy, load_policy  # noqa: E402
from ma_ledger.engine import (  # noqa: E402
    compare_integration_postures,
    find_scope_bleed,
    find_transitive_attack_paths,
    run_integration_audit,
)
from ma_ledger.fixtures import DEFAULT_CORPUS_PATH  # noqa: E402
from ma_ledger.models import VALID_PHASES  # noqa: E402

OUT_DIR = ROOT / "docs" / "experiments"


def _write_json(name: str, payload: dict[str, object]) -> Path:
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    target = OUT_DIR / name
    target.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    return target


def main() -> int:
    assets, links = load_corpus(DEFAULT_CORPUS_PATH)
    policy = load_policy(DEFAULT_POLICY_PATH)
    asset_map = {a.asset_id: a for a in assets}
    link_map = {lnk.link_id: lnk for lnk in links}

    # Experiment 1: Standalone baseline vs Day-1 / Day-30 / Day-90 exposure growth
    report = run_integration_audit(assets, links, policy, phase_cutoff="day_90")
    non_enclave_count = sum(
        1 for a in assets if "ePHI" not in a.regulated_scopes and "CDE" not in a.regulated_scopes
    )
    phase_rows = []
    for phase in VALID_PHASES:
        s = report.phase_summaries[phase]
        bleed_rate = round(100.0 * s.scope_bleed_assets / non_enclave_count, 2)
        phase_rows.append({**asdict(s), "non_enclave_bleed_rate_pct": bleed_rate})

    exp1 = {
        "experiment": "exp1_phased_exposure_growth",
        "total_assets": len(assets),
        "acquirer_assets": sum(1 for a in assets if a.org == "acquirer"),
        "target_assets": sum(1 for a in assets if a.org == "target"),
        "non_enclave_assets": non_enclave_count,
        "baseline_links": sum(1 for lnk in links if lnk.phase == "baseline"),
        "proposed_integration_links": sum(1 for lnk in links if lnk.phase != "baseline"),
        "asset_resolution_floor_pct": round(100.0 / len(assets), 2),
        "non_enclave_resolution_floor_pct": round(100.0 / non_enclave_count, 2),
        "phases": phase_rows,
    }
    _write_json("exp1_phased_exposure_growth.json", exp1)

    # Experiment 2: Integration posture comparison & v0.1.0 read-only telemetry war story
    postures = compare_integration_postures(assets, links, policy)
    siem_pool = sum(1 for a in assets if a.zone == "siem_ops")
    by_posture = {p.posture: p for p in postures}
    v010_extra_bleed = (
        by_posture["naive_v010_unfiltered"].scope_bleed_assets
        - by_posture["directed_day90_unsegmented"].scope_bleed_assets
    )
    v010_extra_inet = (
        by_posture["naive_v010_unfiltered"].internet_crown_jewel_paths
        - by_posture["directed_day90_unsegmented"].internet_crown_jewel_paths
    )
    exp2 = {
        "experiment": "exp2_posture_and_v010_war_story",
        "siem_ops_asset_pool": siem_pool,
        "siem_resolution_floor_pct": round(100.0 / siem_pool, 2),
        "v010_false_positive_bleed_delta": v010_extra_bleed,
        "v010_false_positive_inet_delta": v010_extra_inet,
        "v010_siem_fp_assets": by_posture["naive_v010_unfiltered"].readonly_telemetry_fp_assets,
        "directed_siem_fp_assets": (
            by_posture["directed_day90_unsegmented"].readonly_telemetry_fp_assets
        ),
        "zero_trust_blocked_links": by_posture["zero_trust_gated"].blocked_links,
        "postures": [asdict(p) for p in postures],
    }
    _write_json("exp2_posture_and_v010_war_story.json", exp2)

    # Experiment 3: Hop-depth sensitivity sweep (1..6 hops at Day-90)
    depth_rows = []
    for depth in range(1, 7):
        pol = LedgerPolicy(max_hop_depth=depth)
        r = run_integration_audit(assets, links, pol, phase_cutoff="day_90")
        s = r.phase_summaries["day_90"]
        depth_rows.append(
            {
                "max_hop_depth": depth,
                "scope_bleed_assets": s.scope_bleed_assets,
                "ephi_bleed_count": s.ephi_bleed_count,
                "cde_bleed_count": s.cde_bleed_count,
                "priv_esc_paths": s.priv_esc_paths,
                "internet_crown_jewel_paths": s.internet_crown_jewel_paths,
                "total_transitive_paths": s.total_transitive_paths,
            }
        )
    exp3 = {
        "experiment": "exp3_hop_depth_sensitivity",
        "phase_cutoff": "day_90",
        "hop_sweep": depth_rows,
    }
    _write_json("exp3_hop_depth_sensitivity.json", exp3)

    # Experiment 4: Link chokepoint ranking (Day-90 bleed findings + attack paths per link)
    bleed_findings = find_scope_bleed(assets, links, "day_90", policy)
    attack_paths = find_transitive_attack_paths(assets, links, "day_90", policy)
    chokepoints = []
    for lnk in links:
        if lnk.phase == "baseline":
            continue
        bleed_hits = sum(1 for f in bleed_findings if lnk.link_id in f.link_ids)
        path_hits = sum(1 for p in attack_paths if lnk.link_id in p.link_ids)
        total_hits = bleed_hits + path_hits
        if total_hits > 0:
            chokepoints.append(
                {
                    "link_id": lnk.link_id,
                    "phase": lnk.phase,
                    "link_type": lnk.link_type,
                    "direction": lnk.direction,
                    "source_id": lnk.source_id,
                    "source_org": asset_map[lnk.source_id].org,
                    "target_id": lnk.target_id,
                    "target_org": asset_map[lnk.target_id].org,
                    "bleed_findings_enabled": bleed_hits,
                    "attack_paths_enabled": path_hits,
                    "total_exposures_enabled": total_hits,
                }
            )
    chokepoints.sort(
        key=lambda row: (-int(row["total_exposures_enabled"]), str(row["link_id"]))
    )
    exp4 = {
        "experiment": "exp4_link_chokepoint_ranking",
        "total_proposed_links": sum(1 for lnk in links if lnk.phase != "baseline"),
        "hazardous_links_count": len(chokepoints),
        "top_chokepoint": chokepoints[0] if chokepoints else None,
        "ranked_links": chokepoints,
    }
    _write_json("exp4_link_chokepoint_ranking.json", exp4)

    print("Experiments complete:")
    print(
        f"  Exp 1: Day-90 bleed={report.phase_summaries['day_90'].scope_bleed_assets}/"
        f"{non_enclave_count} non-enclave assets, "
        f"PrivEsc={report.phase_summaries['day_90'].priv_esc_paths}, "
        f"Inet->CJ={report.phase_summaries['day_90'].internet_crown_jewel_paths}"
    )
    print(
        f"  Exp 2: v0.1.0 inflated bleed by +{v010_extra_bleed} assets "
        f"({exp2['v010_siem_fp_assets']}/{siem_pool} SIEM FPs) -> 0 after fix"
    )
    print(
        f"  Exp 3: 1-hop misses "
        f"{depth_rows[4]['scope_bleed_assets'] - depth_rows[0]['scope_bleed_assets']} "
        f"bleed assets and "
        f"{depth_rows[4]['total_transitive_paths'] - depth_rows[0]['total_transitive_paths']} "
        "attack paths seen at 5 hops"
    )
    top = chokepoints[0]
    print(
        f"  Exp 4: Top chokepoint {top['link_id']} ({link_map[str(top['link_id'])].link_type}) "
        f"enables {top['total_exposures_enabled']} exposures"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
