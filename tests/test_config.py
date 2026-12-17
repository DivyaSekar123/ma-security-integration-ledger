"""Property-named unit tests for ma_ledger.config policy loading and validation."""
from __future__ import annotations

import json
from pathlib import Path
import tempfile
import unittest

from ma_ledger.config import DEFAULT_POLICY_PATH, LedgerPolicy, load_policy


class TestLedgerPolicyConfig(unittest.TestCase):
    def test_default_policy_file_loads_strict_zero_thresholds(self) -> None:
        policy = load_policy(DEFAULT_POLICY_PATH)
        self.assertEqual(policy.policy_version, "1.0")
        self.assertEqual(policy.max_scope_bleed_assets, 0)
        self.assertEqual(policy.max_priv_esc_paths, 0)
        self.assertEqual(policy.max_internet_to_crown_jewel_paths, 0)
        self.assertEqual(policy.max_hop_depth, 5)
        self.assertEqual(policy.regulated_bleed_scopes, ("ePHI", "CDE"))

    def test_load_policy_without_argument_uses_default_path(self) -> None:
        policy = load_policy()
        self.assertTrue(policy.block_unsegmented_vpc_peering)
        self.assertTrue(policy.block_bidirectional_ad_trust)
        self.assertTrue(policy.require_mfa_on_cross_org_federation)

    def test_negative_scope_bleed_limit_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            LedgerPolicy(max_scope_bleed_assets=-1)

    def test_negative_priv_esc_limit_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            LedgerPolicy(max_priv_esc_paths=-1)

    def test_negative_internet_crown_jewel_limit_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            LedgerPolicy(max_internet_to_crown_jewel_paths=-2)

    def test_hop_depth_below_one_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            LedgerPolicy(max_hop_depth=0)

    def test_hop_depth_above_ten_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            LedgerPolicy(max_hop_depth=11)

    def test_empty_regulated_bleed_scopes_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            LedgerPolicy(regulated_bleed_scopes=())

    def test_none_scope_in_regulated_bleed_scopes_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            LedgerPolicy(regulated_bleed_scopes=("NONE",))

    def test_unknown_scope_in_regulated_bleed_scopes_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            LedgerPolicy(regulated_bleed_scopes=("FEDRAMP",))

    def test_missing_policy_file_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            load_policy(Path("/tmp/nonexistent_ma_policy_999.json"))

    def test_malformed_policy_json_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{not-json", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_policy(bad)

    def test_non_object_policy_json_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "list.json"
            bad.write_text("[]", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_policy(bad)

    def test_non_list_regulated_bleed_scopes_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "scopes.json"
            bad.write_text(json.dumps({"regulated_bleed_scopes": "ePHI"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_policy(bad)

    def test_custom_relaxed_policy_parses_all_fields_cleanly(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            cfg = Path(tmp) / "custom.json"
            cfg.write_text(
                json.dumps(
                    {
                        "policy_version": "2.0",
                        "max_scope_bleed_assets": 5,
                        "max_priv_esc_paths": 2,
                        "max_internet_to_crown_jewel_paths": 1,
                        "max_hop_depth": 3,
                        "regulated_bleed_scopes": ["ePHI"],
                        "block_unsegmented_vpc_peering": False,
                        "block_bidirectional_ad_trust": False,
                        "require_mfa_on_cross_org_federation": False,
                    }
                ),
                encoding="utf-8",
            )
            policy = load_policy(cfg)
            self.assertEqual(policy.max_scope_bleed_assets, 5)
            self.assertEqual(policy.max_hop_depth, 3)
            self.assertEqual(policy.regulated_bleed_scopes, ("ePHI",))
            self.assertFalse(policy.block_unsegmented_vpc_peering)


if __name__ == "__main__":
    unittest.main()
