# Changelog

All notable changes to `ma-security-integration-ledger` are documented in this file.

## [1.0.0] - 2026-12-17
### Added
- Published full `README.md` with pure-HTML hero header, 16 machine-checked anchored receipts, per-claim experiment tables, v0.1.0 war story, architecture diagram, high-DPI charts, executive report screenshot, and terminal replay GIF/MP4.
- Verified fresh-clone offline execution (`make verify`) and break-the-checker mutation guard.

## [0.3.0] - 2026-12-17
### Added
- Added `.github/workflows/ci.yml` matrix across Python 3.11, 3.12, and 3.13 (`fail-fast: false`).
- Added five Architecture Decision Records (`docs/adr/ADR-001` through `ADR-005`).
- Added dark-mode `docs/banner.svg`, light-background `docs/architecture.svg`, two high-DPI matplotlib charts, contrast-verified executive report screenshot (`docs/screenshots/ma_report_preview.png`), real CLI replay (`docs/demo.gif`, `docs/demo.mp4`), 1280x640 `assets/social-preview.png`, and zero-CDN interactive `docs/index.html`.

## [0.2.0] - 2026-12-17
### Added
- Added 85 property-named unit and invariant tests across five test modules achieving 99.82% AST line coverage, including a pinned regression guard for the v0.1.0 read-only telemetry bug.
- Added four deterministic experiments (`experiments/run_all.py`) writing JSON receipts under `docs/experiments/`.
- Added `tools/collect_metrics.py` and `tools/check_numbers.py` for direct README receipt verification.

### Fixed
- Restricted lateral movement and regulatory scope bleed in `src/ma_ledger/engine.py` to directed write, peering, federation, and replication edges, eliminating 7/7 benign SIEM false positives (+17 inflated bleed assets).
- Added `compare_integration_postures()` and `--zero-trust` simulation mode in CLI.

## [0.1.0] - 2026-12-17
### Added
- Implemented core `src/ma_ledger/` library (`models.py`, `config.py`, `fixtures.py`, `adapter.py`, `engine.py`, `store.py`, `cli.py`), deterministic 48-asset and 46-link corpus, SQLite schema with three analytical views, and offline verification scaffold.
