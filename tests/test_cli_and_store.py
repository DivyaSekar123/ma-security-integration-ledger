"""Property-named unit tests for ma_ledger.cli and ma_ledger.store SQLite views."""
from __future__ import annotations

import io
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest
from unittest.mock import patch

from ma_ledger.cli import main as cli_main
from ma_ledger.config import LedgerPolicy
from ma_ledger.engine import run_integration_audit
from ma_ledger.fixtures import build_default_corpus, write_default_corpus
from ma_ledger.store import export_audit_to_sqlite, query_view


class TestCliAndSqliteStore(unittest.TestCase):
    def test_cli_audit_default_returns_zero_and_prints_summary(self) -> None:
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = cli_main(["audit"])
        self.assertEqual(rc, 0)
        self.assertIn("Phase=day_90", buf.getvalue())
        self.assertIn("Bleed=14", buf.getvalue())

    def test_cli_audit_compare_prints_phase_and_posture_tables(self) -> None:
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = cli_main(["audit", "--compare"])
        self.assertEqual(rc, 0)
        out = buf.getvalue()
        self.assertIn("Standalone vs Phased Integration Exposure", out)
        self.assertIn("Integration Posture Comparison", out)
        self.assertIn("naive_v010_unfiltered", out)
        self.assertIn("zero_trust_gated", out)

    def test_cli_audit_strict_exits_one_on_day_90_violations(self) -> None:
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc = cli_main(["audit", "--strict"])
        self.assertEqual(rc, 1)
        self.assertIn("POLICY VIOLATION", buf.getvalue())

    def test_cli_audit_strict_exits_zero_on_baseline_or_zero_trust(self) -> None:
        buf = io.StringIO()
        with patch("sys.stdout", buf):
            rc_base = cli_main(["audit", "--phase", "baseline", "--strict"])
            rc_zt = cli_main(["audit", "--zero-trust", "--strict"])
        self.assertEqual(rc_base, 0)
        self.assertEqual(rc_zt, 0)

    def test_cli_invalid_corpus_path_exits_two(self) -> None:
        err = io.StringIO()
        with patch("sys.stderr", err):
            rc = cli_main(["audit", "--corpus", "/tmp/does_not_exist_999.json"])
        self.assertEqual(rc, 2)
        self.assertIn("INPUT ERROR", err.getvalue())

    def test_cli_malformed_corpus_exits_two(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            bad = Path(tmp) / "bad_corpus.json"
            bad.write_text('{"assets": [], "links": []}', encoding="utf-8")
            err = io.StringIO()
            with patch("sys.stderr", err):
                rc = cli_main(["audit", "--corpus", str(bad)])
            self.assertEqual(rc, 2)
            self.assertIn("INPUT ERROR", err.getvalue())

    def test_cli_invalid_policy_path_exits_two(self) -> None:
        err = io.StringIO()
        with patch("sys.stderr", err):
            rc = cli_main(["audit", "--policy", "/tmp/missing_policy_999.json"])
        self.assertEqual(rc, 2)

    def test_cli_export_json_writes_valid_structured_report(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            out_json = Path(tmp) / "report.json"
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc = cli_main(["audit", "--export-json", str(out_json)])
            self.assertEqual(rc, 0)
            data = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(data["phase_cutoff"], "day_90")
            self.assertEqual(data["total_assets"], 48)
            self.assertEqual(len(data["posture_comparisons"]), 4)
            self.assertEqual(len(data["scope_bleed_findings"]), 15)

    def test_cli_export_db_populates_tables_and_all_three_analytical_views(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "ma_ledger.sqlite3"
            buf = io.StringIO()
            with patch("sys.stdout", buf):
                rc = cli_main(["audit", "--export-db", str(db_path)])
            self.assertEqual(rc, 0)
            self.assertTrue(db_path.exists())

            bleed_view = query_view(db_path, "v_scope_bleed_by_phase")
            path_view = query_view(db_path, "v_cross_org_attack_paths")
            link_view = query_view(db_path, "v_high_risk_integration_links")
            self.assertGreater(len(bleed_view), 0)
            self.assertEqual(len(path_view), 28)
            self.assertGreater(len(link_view), 0)

    def test_export_audit_to_sqlite_overwrites_existing_db_cleanly(self) -> None:
        assets, links = build_default_corpus()
        report = run_integration_audit(assets, links, LedgerPolicy(), phase_cutoff="day_90")
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "ledger.sqlite3"
            export_audit_to_sqlite(db_path, assets, links, report)
            export_audit_to_sqlite(db_path, assets, links, report)
            conn = sqlite3.connect(str(db_path))
            try:
                count = conn.execute("SELECT COUNT(*) FROM assets").fetchone()[0]
                runs = conn.execute("SELECT COUNT(*) FROM audit_runs").fetchone()[0]
            finally:
                conn.close()
            self.assertEqual(count, 48)
            self.assertEqual(runs, 1)

    def test_export_audit_missing_schema_raises_value_error(self) -> None:
        assets, links = build_default_corpus()
        report = run_integration_audit(assets, links, LedgerPolicy(), phase_cutoff="day_90")
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ValueError):
                export_audit_to_sqlite(
                    Path(tmp) / "x.sqlite3",
                    assets,
                    links,
                    report,
                    schema_path=Path(tmp) / "missing.sql",
                )

    def test_query_view_rejects_unknown_view_name(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            db_path = Path(tmp) / "empty.sqlite3"
            with self.assertRaises(ValueError):
                query_view(db_path, "sqlite_master")

    def test_write_default_corpus_writes_valid_json_to_custom_path(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp) / "corpus.json"
            written = write_default_corpus(target)
            self.assertEqual(written, target)
            parsed = json.loads(target.read_text(encoding="utf-8"))
            self.assertEqual(len(parsed["assets"]), 48)
            self.assertEqual(len(parsed["links"]), 46)


if __name__ == "__main__":
    unittest.main()
