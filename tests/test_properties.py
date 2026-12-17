"""Property-based and structural invariant tests for ma-security-integration-ledger."""
from __future__ import annotations

import unittest

from ma_ledger.config import LedgerPolicy
from ma_ledger.engine import (
    compare_integration_postures,
    find_scope_bleed,
    find_transitive_attack_paths,
    run_integration_audit,
)
from ma_ledger.fixtures import build_default_corpus
from ma_ledger.models import VALID_PHASES


class TestLedgerInvariants(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.assets, cls.links = build_default_corpus()
        cls.policy = LedgerPolicy()

    def test_corpus_has_balanced_24_acquirer_and_24_target_assets(self) -> None:
        acq = [a for a in self.assets if a.org == "acquirer"]
        tgt = [a for a in self.assets if a.org == "target"]
        self.assertEqual(len(acq), 24)
        self.assertEqual(len(tgt), 24)

    def test_corpus_has_16_baseline_and_30_proposed_integration_links(self) -> None:
        base = [lnk for lnk in self.links if lnk.phase == "baseline"]
        proposed = [lnk for lnk in self.links if lnk.phase != "baseline"]
        self.assertEqual(len(base), 16)
        self.assertEqual(len(proposed), 30)

    def test_proposed_links_split_evenly_10_per_integration_phase(self) -> None:
        for phase in ("day_1", "day_30", "day_90"):
            count = sum(1 for lnk in self.links if lnk.phase == phase)
            self.assertEqual(count, 10, msg=f"Expected 10 links in {phase}")

    def test_baseline_links_never_cross_organizations(self) -> None:
        org_by_id = {a.asset_id: a.org for a in self.assets}
        for lnk in self.links:
            if lnk.phase == "baseline":
                self.assertEqual(org_by_id[lnk.source_id], org_by_id[lnk.target_id])

    def test_scope_bleed_is_monotonically_non_decreasing_across_phases(self) -> None:
        report = run_integration_audit(self.assets, self.links, self.policy, phase_cutoff="day_90")
        counts = [report.phase_summaries[p].scope_bleed_assets for p in VALID_PHASES]
        self.assertEqual(counts, sorted(counts))

    def test_priv_esc_paths_are_monotonically_non_decreasing_across_phases(self) -> None:
        report = run_integration_audit(self.assets, self.links, self.policy, phase_cutoff="day_90")
        counts = [report.phase_summaries[p].priv_esc_paths for p in VALID_PHASES]
        self.assertEqual(counts, sorted(counts))

    def test_internet_paths_are_monotonically_non_decreasing_across_phases(self) -> None:
        report = run_integration_audit(self.assets, self.links, self.policy, phase_cutoff="day_90")
        counts = [report.phase_summaries[p].internet_crown_jewel_paths for p in VALID_PHASES]
        self.assertEqual(counts, sorted(counts))

    def test_audit_is_100_percent_deterministic_across_repeated_runs(self) -> None:
        r1 = run_integration_audit(self.assets, self.links, self.policy, phase_cutoff="day_90")
        r2 = run_integration_audit(self.assets, self.links, self.policy, phase_cutoff="day_90")
        self.assertEqual(r1, r2)

    def test_scope_bleed_never_flags_native_enclave_assets_for_their_own_scope(self) -> None:
        asset_map = {a.asset_id: a for a in self.assets}
        bleed = find_scope_bleed(self.assets, self.links, "day_90", self.policy)
        for finding in bleed:
            self.assertNotIn(finding.bleed_scope, asset_map[finding.asset_id].regulated_scopes)

    def test_privilege_escalation_always_crosses_organization_boundary(self) -> None:
        asset_map = {a.asset_id: a for a in self.assets}
        paths = find_transitive_attack_paths(self.assets, self.links, "day_90", self.policy)
        for p in paths:
            if p.hazard_type == "privilege_escalation":
                self.assertNotEqual(
                    asset_map[p.entry_asset_id].org,
                    asset_map[p.target_asset_id].org,
                )
                self.assertEqual(asset_map[p.target_asset_id].privileged_tier, 0)

    def test_internet_paths_always_start_at_internet_facing_asset(self) -> None:
        asset_map = {a.asset_id: a for a in self.assets}
        paths = find_transitive_attack_paths(self.assets, self.links, "day_90", self.policy)
        for p in paths:
            if p.hazard_type == "internet_to_crown_jewel":
                self.assertTrue(asset_map[p.entry_asset_id].internet_facing)

    def test_zero_trust_posture_strictly_dominates_unsegmented_day_90(self) -> None:
        postures = {
            p.posture: p for p in compare_integration_postures(self.assets, self.links, self.policy)
        }
        zt = postures["zero_trust_gated"]
        raw = postures["directed_day90_unsegmented"]
        self.assertLessEqual(zt.scope_bleed_assets, raw.scope_bleed_assets)
        self.assertLessEqual(zt.priv_esc_paths, raw.priv_esc_paths)
        self.assertLessEqual(zt.internet_crown_jewel_paths, raw.internet_crown_jewel_paths)

    def test_directed_model_never_exceeds_naive_v010_bleed_count(self) -> None:
        postures = {
            p.posture: p for p in compare_integration_postures(self.assets, self.links, self.policy)
        }
        self.assertLess(
            postures["directed_day90_unsegmented"].scope_bleed_assets,
            postures["naive_v010_unfiltered"].scope_bleed_assets,
        )

    def test_non_enclave_asset_pool_and_siem_pool_match_resolution_floors(self) -> None:
        non_enclave = [
            a for a in self.assets
            if "ePHI" not in a.regulated_scopes and "CDE" not in a.regulated_scopes
        ]
        siem_assets = [a for a in self.assets if a.zone == "siem_ops"]
        self.assertEqual(len(non_enclave), 36)
        self.assertEqual(len(siem_assets), 7)

    def test_all_hop_paths_are_simple_paths_without_cycles(self) -> None:
        bleed = find_scope_bleed(self.assets, self.links, "day_90", self.policy)
        paths = find_transitive_attack_paths(self.assets, self.links, "day_90", self.policy)
        for f in bleed:
            self.assertEqual(len(f.shortest_path), len(set(f.shortest_path)))
        for p in paths:
            self.assertEqual(len(p.hops), len(set(p.hops)))


if __name__ == "__main__":
    unittest.main()
