"""Property-named unit tests for ma_ledger.adapter strict payload validation."""
from __future__ import annotations

import copy
import json
from pathlib import Path
import tempfile
import unittest

from ma_ledger.adapter import load_corpus, validate_corpus_payload
from ma_ledger.fixtures import DEFAULT_CORPUS_PATH


def _sample_payload() -> dict[str, object]:
    return json.loads(DEFAULT_CORPUS_PATH.read_text(encoding="utf-8"))


class TestWireAdapterValidation(unittest.TestCase):
    def test_default_committed_corpus_loads_48_assets_and_46_links(self) -> None:
        assets, links = load_corpus(DEFAULT_CORPUS_PATH)
        self.assertEqual(len(assets), 48)
        self.assertEqual(len(links), 46)

    def test_missing_corpus_file_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            load_corpus(Path("/tmp/missing_ma_corpus_999.json"))

    def test_malformed_json_file_raises_value_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad.json"
            bad.write_text("{broken", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_corpus(bad)

    def test_non_dict_root_payload_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            validate_corpus_payload(["not", "a", "dict"])

    def test_missing_links_key_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            validate_corpus_payload({"assets": []})

    def test_empty_assets_list_raises_value_error(self) -> None:
        with self.assertRaises(ValueError):
            validate_corpus_payload({"assets": [], "links": []})

    def test_non_dict_asset_entry_raises_value_error(self) -> None:
        payload = _sample_payload()
        payload["assets"] = ["bad-entry"]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload)

    def test_missing_asset_required_field_raises_value_error(self) -> None:
        payload = _sample_payload()
        del payload["assets"][0]["zone"]  # type: ignore[index]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload)

    def test_empty_asset_id_raises_value_error(self) -> None:
        payload = _sample_payload()
        payload["assets"][0]["asset_id"] = "   "  # type: ignore[index]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload)

    def test_duplicate_asset_id_raises_value_error(self) -> None:
        payload = _sample_payload()
        dup = copy.deepcopy(payload["assets"][0])  # type: ignore[index]
        payload["assets"].append(dup)  # type: ignore[attr-defined]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload)

    def test_invalid_asset_org_raises_value_error(self) -> None:
        payload = _sample_payload()
        payload["assets"][0]["org"] = "third_party"  # type: ignore[index]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload)

    def test_empty_regulated_scopes_raises_value_error(self) -> None:
        payload = _sample_payload()
        payload["assets"][0]["regulated_scopes"] = []  # type: ignore[index]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload)

    def test_invalid_regulated_scope_raises_value_error(self) -> None:
        payload = _sample_payload()
        payload["assets"][0]["regulated_scopes"] = ["ITAR"]  # type: ignore[index]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload)

    def test_invalid_privileged_tier_raises_value_error(self) -> None:
        payload = _sample_payload()
        payload["assets"][0]["privileged_tier"] = 3  # type: ignore[index]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload)

    def test_boolean_privileged_tier_is_rejected(self) -> None:
        payload = _sample_payload()
        payload["assets"][0]["privileged_tier"] = True  # type: ignore[index]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload)

    def test_invalid_criticality_raises_value_error(self) -> None:
        payload = _sample_payload()
        payload["assets"][0]["criticality"] = "extreme"  # type: ignore[index]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload)

    def test_out_of_range_baseline_risk_score_raises_value_error(self) -> None:
        payload = _sample_payload()
        payload["assets"][0]["baseline_risk_score"] = 105.0  # type: ignore[index]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload)

    def test_non_numeric_baseline_risk_score_raises_value_error(self) -> None:
        payload = _sample_payload()
        payload["assets"][0]["baseline_risk_score"] = False  # type: ignore[index]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload)

    def test_non_boolean_mfa_enforced_raises_value_error(self) -> None:
        payload = _sample_payload()
        payload["assets"][0]["mfa_enforced"] = "yes"  # type: ignore[index]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload)

    def test_non_list_links_raises_value_error(self) -> None:
        payload = _sample_payload()
        payload["links"] = {}
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload)

    def test_dangling_source_id_raises_value_error(self) -> None:
        payload = _sample_payload()
        payload["links"][0]["source_id"] = "ghost-node"  # type: ignore[index]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload)

    def test_dangling_target_id_raises_value_error(self) -> None:
        payload = _sample_payload()
        payload["links"][0]["target_id"] = "ghost-node"  # type: ignore[index]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload)

    def test_self_loop_link_raises_value_error(self) -> None:
        payload = _sample_payload()
        src = payload["links"][0]["source_id"]  # type: ignore[index]
        payload["links"][0]["target_id"] = src  # type: ignore[index]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload)

    def test_invalid_link_phase_type_direction_and_duplicate_raise_value_error(self) -> None:
        for field_name, bad_val in (
            ("phase", "day_365"),
            ("link_type", "carrier_pigeon"),
            ("direction", "omni"),
        ):
            payload = _sample_payload()
            payload["links"][0][field_name] = bad_val  # type: ignore[index]
            with self.assertRaises(ValueError):
                validate_corpus_payload(payload)

        payload_dup = _sample_payload()
        payload_dup["links"].append(copy.deepcopy(payload_dup["links"][0]))  # type: ignore
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload_dup)

        payload_missing = _sample_payload()
        del payload_missing["links"][0]["description"]  # type: ignore[index]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload_missing)

        payload_empty_id = _sample_payload()
        payload_empty_id["links"][0]["link_id"] = ""  # type: ignore[index]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload_empty_id)

        payload_non_dict = _sample_payload()
        payload_non_dict["links"] = ["bad"]
        with self.assertRaises(ValueError):
            validate_corpus_payload(payload_non_dict)


if __name__ == "__main__":
    unittest.main()
