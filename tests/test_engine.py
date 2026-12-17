"""Property-named unit tests for ma_ledger.engine including v0.1.0 regression guard."""
from __future__ import annotations

import unittest

from ma_ledger.config import LedgerPolicy
from ma_ledger.engine import (
    build_adjacency,
    compare_integration_postures,
    filter_links_by_phase,
    find_scope_bleed,
    find_transitive_attack_paths,
    is_link_blocked_by_zero_trust,
    run_integration_audit,
)
from ma_ledger.fixtures import build_default_corpus


class TestTransitiveGraphEngine(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.assets, cls.links = build_default_corpus()
        cls.policy = LedgerPolicy()
        cls.asset_map = {a.asset_id: a for a in cls.assets}

    def test_standalone_baseline_passes_with_zero_bleed_and_zero_cross_org_paths(self) -> None:
        report = run_integration_audit(
            self.assets, self.links, self.policy, phase_cutoff="baseline"
        )
        self.assertTrue(report.gate_passed)
        self.assertEqual(len(report.scope_bleed_findings), 0)
        self.assertEqual(len(report.transitive_paths), 0)
        self.assertEqual(report.active_links, 16)

    def test_day_1_exposes_shared_trust_priv_esc_with_zero_scope_bleed(self) -> None:
        report = run_integration_audit(self.assets, self.links, self.policy, phase_cutoff="day_1")
        s = report.phase_summaries["day_1"]
        self.assertFalse(report.gate_passed)
        self.assertEqual(s.scope_bleed_assets, 0)
        self.assertEqual(s.priv_esc_paths, 6)
        self.assertEqual(s.internet_crown_jewel_paths, 5)
        self.assertEqual(s.readonly_telemetry_bleed_assets, 0)

    def test_day_30_exposes_ephi_and_cde_scope_bleed_via_vpc_peering_and_api_write(self) -> None:
        report = run_integration_audit(self.assets, self.links, self.policy, phase_cutoff="day_30")
        s = report.phase_summaries["day_30"]
        self.assertEqual(s.scope_bleed_assets, 11)
        self.assertEqual(s.ephi_bleed_count, 7)
        self.assertEqual(s.cde_bleed_count, 4)
        self.assertEqual(s.priv_esc_paths, 7)
        self.assertEqual(s.internet_crown_jewel_paths, 7)

    def test_day_90_reaches_14_scope_bleed_assets_16_priv_esc_and_12_inet_paths(self) -> None:
        report = run_integration_audit(self.assets, self.links, self.policy, phase_cutoff="day_90")
        s = report.phase_summaries["day_90"]
        self.assertEqual(s.active_links, 46)
        self.assertEqual(s.scope_bleed_assets, 14)
        self.assertEqual(s.ephi_bleed_count, 10)
        self.assertEqual(s.cde_bleed_count, 5)
        self.assertEqual(s.priv_esc_paths, 16)
        self.assertEqual(s.internet_crown_jewel_paths, 12)
        self.assertEqual(len(report.policy_violations), 3)

    def test_v010_regression_readonly_links_produce_zero_siem_false_positives(self) -> None:
        """Pinned regression test for the v0.1.0 read-only telemetry bidirectional bug."""
        naive_bleed = find_scope_bleed(
            self.assets, self.links, "day_90", self.policy, include_readonly_links=True
        )
        fixed_bleed = find_scope_bleed(
            self.assets, self.links, "day_90", self.policy, include_readonly_links=False
        )
        naive_siem = {
            f.asset_id for f in naive_bleed if self.asset_map[f.asset_id].zone == "siem_ops"
        }
        fixed_siem = {
            f.asset_id for f in fixed_bleed if self.asset_map[f.asset_id].zone == "siem_ops"
        }
        self.assertEqual(len(naive_siem), 7)
        self.assertEqual(len(fixed_siem), 0)
        naive_unique = {f.asset_id for f in naive_bleed}
        fixed_unique = {f.asset_id for f in fixed_bleed}
        self.assertEqual(len(naive_unique) - len(fixed_unique), 17)

    def test_acq_erp_finance_inherits_both_ephi_and_cde_bleed_by_day_90(self) -> None:
        bleed = find_scope_bleed(self.assets, self.links, "day_90", self.policy)
        erp_scopes = {f.bleed_scope for f in bleed if f.asset_id == "acq-erp-finance"}
        self.assertEqual(erp_scopes, {"ePHI", "CDE"})

    def test_target_analytics_chain_inherits_ephi_in_three_hops(self) -> None:
        bleed = find_scope_bleed(self.assets, self.links, "day_30", self.policy)
        by_id = {(f.asset_id, f.bleed_scope): f for f in bleed}
        self.assertEqual(by_id[("tgt-analytics-vpc", "ePHI")].hop_count, 1)
        self.assertEqual(by_id[("tgt-bi-reporting", "ePHI")].hop_count, 2)
        self.assertEqual(by_id[("tgt-ml-feature-store", "ePHI")].hop_count, 3)

    def test_internet_helpdesk_reaches_acquirer_pki_root_ca_by_day_90(self) -> None:
        paths = find_transitive_attack_paths(self.assets, self.links, "day_90", self.policy)
        matches = [
            p for p in paths
            if p.hazard_type == "internet_to_crown_jewel"
            and p.entry_asset_id == "tgt-helpdesk-portal"
            and p.target_asset_id == "acq-pki-root-ca"
        ]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].hop_count, 4)

    def test_internet_partner_gateway_reaches_acquirer_cde_ledger_on_day_30(self) -> None:
        paths = find_transitive_attack_paths(self.assets, self.links, "day_30", self.policy)
        matches = [
            p for p in paths
            if p.hazard_type == "internet_to_crown_jewel"
            and p.entry_asset_id == "tgt-partner-gateway"
            and p.target_asset_id == "acq-cde-ledger"
        ]
        self.assertEqual(len(matches), 1)
        self.assertEqual(matches[0].regulated_scope, "CDE")

    def test_zero_trust_gate_blocks_14_links_and_eliminates_bleed_and_paths(self) -> None:
        report = run_integration_audit(
            self.assets, self.links, self.policy, phase_cutoff="day_90", enforce_zero_trust=True
        )
        self.assertTrue(report.gate_passed)
        self.assertEqual(report.active_links, 32)
        self.assertEqual(len(report.scope_bleed_findings), 0)
        self.assertEqual(len(report.transitive_paths), 0)

    def test_compare_integration_postures_returns_four_ordered_postures(self) -> None:
        postures = compare_integration_postures(self.assets, self.links, self.policy)
        names = [p.posture for p in postures]
        self.assertEqual(
            names,
            [
                "standalone_dd",
                "naive_v010_unfiltered",
                "directed_day90_unsegmented",
                "zero_trust_gated",
            ],
        )
        by_name = {p.posture: p for p in postures}
        self.assertEqual(by_name["naive_v010_unfiltered"].readonly_telemetry_fp_assets, 7)
        self.assertEqual(by_name["directed_day90_unsegmented"].readonly_telemetry_fp_assets, 0)
        self.assertEqual(by_name["zero_trust_gated"].blocked_links, 14)
        self.assertTrue(by_name["zero_trust_gated"].gate_passed)

    def test_filter_links_by_phase_rejects_unknown_phase(self) -> None:
        with self.assertRaises(ValueError):
            filter_links_by_phase(self.links, "day_180")

    def test_build_adjacency_excludes_readonly_links_by_default(self) -> None:
        graph = build_adjacency(self.links, include_readonly_links=False)
        for edges in graph.values():
            for _, lnk in edges:
                self.assertNotIn(lnk.link_type, {"telemetry_readonly", "log_forwarding"})

    def test_build_adjacency_includes_reverse_readonly_when_flag_enabled(self) -> None:
        graph = build_adjacency(self.links, include_readonly_links=True)
        reverse_edges = [
            lnk.link_id for _, lnk in graph.get("acq-siem-collector", [])
            if lnk.link_type == "log_forwarding" and lnk.target_id == "acq-siem-collector"
        ]
        self.assertTrue(len(reverse_edges) >= 2)

    def test_zero_trust_never_blocks_baseline_or_readonly_telemetry_links(self) -> None:
        for lnk in self.links:
            if lnk.phase == "baseline" or lnk.link_type in {"telemetry_readonly", "log_forwarding"}:
                self.assertFalse(is_link_blocked_by_zero_trust(lnk, self.asset_map, self.policy))

    def test_zero_trust_blocks_bidirectional_ad_trust_and_unsegmented_vpc_peering(self) -> None:
        by_id = {lnk.link_id: lnk for lnk in self.links}
        self.assertTrue(
            is_link_blocked_by_zero_trust(by_id["lnk-d1-01"], self.asset_map, self.policy)
        )
        self.assertTrue(
            is_link_blocked_by_zero_trust(by_id["lnk-d30-01"], self.asset_map, self.policy)
        )
        self.assertTrue(
            is_link_blocked_by_zero_trust(by_id["lnk-d1-02"], self.asset_map, self.policy)
        )
        self.assertFalse(
            is_link_blocked_by_zero_trust(by_id["lnk-d30-10"], self.asset_map, self.policy)
        )

    def test_hop_depth_one_misses_multi_hop_bleed_and_attack_paths(self) -> None:
        shallow = LedgerPolicy(max_hop_depth=1)
        deep = LedgerPolicy(max_hop_depth=5)
        r_shallow = run_integration_audit(self.assets, self.links, shallow, phase_cutoff="day_90")
        r_deep = run_integration_audit(self.assets, self.links, deep, phase_cutoff="day_90")
        self.assertLess(
            r_shallow.phase_summaries["day_90"].scope_bleed_assets,
            r_deep.phase_summaries["day_90"].scope_bleed_assets,
        )
        self.assertLess(
            r_shallow.phase_summaries["day_90"].total_transitive_paths,
            r_deep.phase_summaries["day_90"].total_transitive_paths,
        )

    def test_all_transitive_path_scores_are_bounded_between_0_and_100(self) -> None:
        paths = find_transitive_attack_paths(self.assets, self.links, "day_90", self.policy)
        self.assertGreater(len(paths), 0)
        for p in paths:
            self.assertGreaterEqual(p.risk_score, 0.0)
            self.assertLessEqual(p.risk_score, 100.0)
            self.assertEqual(len(p.hops), p.hop_count + 1)
            self.assertEqual(len(p.link_ids), p.hop_count)


if __name__ == "__main__":
    unittest.main()
