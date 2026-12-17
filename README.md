<p align="center">
  <img src="docs/banner.svg" alt="ma-security-integration-ledger hero banner" width="100%">
</p>

<p align="center">
  <a href="https://github.com/DivyaSekar123/ma-security-integration-ledger/actions/workflows/ci.yml"><img src="https://github.com/DivyaSekar123/ma-security-integration-ledger/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://DivyaSekar123.github.io/ma-security-integration-ledger/"><img src="https://img.shields.io/badge/Interactive-Explorer-0284c7" alt="Interactive Explorer"></a>
  <a href="pyproject.toml"><img src="https://img.shields.io/badge/Python-3.11%20|%203.12%20|%203.13-3776ab" alt="Python"></a>
  <a href="docs/metrics.json"><img src="https://img.shields.io/badge/Tests-85%20passing-16a34a" alt="Tests"></a>
  <a href="docs/metrics.json"><img src="https://img.shields.io/badge/Coverage-99.82%25-16a34a" alt="Coverage"></a>
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-MIT-475569" alt="License"></a>
</p>

<p align="center">
  <strong>A deterministic M&amp;A security integration ledger that exposes transitive Day-1, Day-30, and Day-90 regulatory scope bleed (<code>ePHI</code>/<code>CDE</code>) and shared-trust privilege-escalation paths invisible to standalone due-diligence checklists.</strong>
</p>

## The structural impossibility

Standalone M&amp;A due-diligence checklists evaluate the acquiring and target companies in isolation, so they structurally cannot reveal transitive attack paths, regulatory scope bleed (`ePHI`/`CDE` crossing newly peered VPCs or Active Directory forests), or shared-trust privilege escalations created only after network and identity integration begins. Four questions this repository answers that a standalone pre-close review cannot:

1. Which non-enclave systems silently inherit HIPAA `ePHI` or PCI-DSS `CDE` compliance scope across Day-30 VPC peering and Day-90 database replication links?
2. Which Day-1 Active Directory forest trusts and SSO federation bridges allow legacy, non-MFA Target systems to reach Acquirer Tier-0 identity or PKI infrastructure?
3. How many multi-hop attack paths and scope-bleed findings does a 1-hop architecture review miss compared to a 5-hop transitive traversal?
4. Which single chokepoint integration links account for the largest share of post-close risk, and does a zero-trust segmentation gate eliminate bleed without breaking benign SIEM logging?

## Uncomfortable numbers first

On the committed Helios-Vanguard M&amp;A corpus (**48 enterprise assets**: 24 Acquirer, 24 Target; 16 baseline internal links; **30 proposed integration links** across Day 1, Day 30, and Day 90; zero external runtime dependencies):

- **Standalone due diligence reads clean (`0` bleed, `0` attack paths), while Day-90 integration fails hard:** **14 non-enclave assets** (**38.89% of non-enclave estate** out of 36 non-enclave assets) silently inherit regulated compliance scope (**10 ePHI bleed** and **5 CDE bleed**, with `acq-erp-finance` inheriting both).
- **Identity integration breaks Tier-0 on Day 1 before any data VPC is peered:** Day 1 already opens `6` privilege-escalation paths and `5` internet-to-crown-jewel chains, growing by Day 90 to **16 shared-trust privilege-escalation paths** and **12 internet-to-crown-jewel paths** (`28` total transitive attack paths).
- **A 1-hop due-diligence review misses 64% of bleed and 79% of attack paths:** At `max_hop_depth=1`, the ledger sees only `5` bleed assets and `6` attack paths, missing `9` multi-hop bleed assets and `22` multi-hop chains that appear by hop 4.
- **Top chokepoint concentration:** A single Day-1 bidirectional AD forest trust, **lnk-d1-01 (12 exposures)** (`tgt-ad-legacy <-> acq-ad-forest-root`), enables 12 distinct cross-org attack paths on its own.
- **Zero-trust gating requires blocking nearly half of proposed links:** Enforcing segmentation and MFA gates leaves **14 unsafe links blocked** out of 30 proposed links to bring scope bleed and attack paths back to zero.
- **Every zero carries a resolution floor:** Across the 36 non-enclave assets, the minimum detectable non-zero bleed rate is `1/36` (**2.78% non-enclave resolution floor**). Across the 7 benign `siem_ops` assets, `0` false positives after the v0.1.0 fix bounds the false-positive rate at `1/7` (**14.29% SIEM FP floor**).

All figures are verified by **85 tests** at **99.82% line coverage** and four deterministic experiments, re-checked directly against this README by `tools/check_numbers.py` in CI.

## Quickstart

Prerequisites: Python 3.11+ (zero external runtime packages; `pyyaml` is optional for workflow YAML validation, and `matplotlib`/`pillow`/`ffmpeg` are only needed to regenerate charts, social preview cards, and terminal replay videos).

```bash
git clone https://github.com/DivyaSekar123/ma-security-integration-ledger.git
cd ma-security-integration-ledger

# 1. Print standalone vs Day-1/Day-30/Day-90 exposure and 4-posture comparison tables
PYTHONPATH=src python3 -m ma_ledger.cli audit --compare

# 2. Enforce strict CI gate on Day-90 unsegmented integration (exits 1 on violations)
PYTHONPATH=src python3 -m ma_ledger.cli audit --strict

# 3. Simulate zero-trust segmentation and MFA gates (exits 0 when 14 unsafe links are blocked)
PYTHONPATH=src python3 -m ma_ledger.cli audit --zero-trust --strict

# 4. Export assets, links, and findings to SQLite and run analytical views
PYTHONPATH=src python3 -m ma_ledger.cli audit --export-db /tmp/ma_ledger.sqlite3
sqlite3 /tmp/ma_ledger.sqlite3 < scripts/query_ma_ledger.sql

# 5. Run the complete offline verification gate (Unix/macOS or Windows cmd.exe)
make verify
# On Windows without GNU make:
verify.bat
```

Containerized execution (no local Python setup required):

```bash
docker build -t ma-security-integration-ledger .
docker run --rm ma-security-integration-ledger
```

## 1. Phased exposure growth: standalone baseline vs Day-1, Day-30, and Day-90

Evaluating the same 48 assets across integration waves (`docs/experiments/exp1_phased_exposure_growth.json`) shows how clean standalone enclaves degrade as links activate:

| Phase Cutoff | Active Links | Bleed Assets | ePHI | CDE | PrivEsc Paths | Inet->CJ Paths | SIEM FPs | Strict Gate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `baseline` (standalone DD) | 16 | 0 (0.00%) | 0 | 0 | 0 | 0 | 0 | `PASS` |
| `day_1` (AD/SSO & SIEM) | 26 | 0 (0.00%) | 0 | 0 | 6 | 5 | 0 | `FAIL` |
| `day_30` (VPC peering & APIs) | 36 | 11 (30.56%) | 7 | 4 | 7 | 7 | 0 | `FAIL` |
| `day_90` (DB repl & DMZ) | 46 | 14 (38.89%) | 10 | 5 | 16 | 12 | 0 | `FAIL` |

Representative multi-hop regulatory scope-bleed chains discovered at Day 30 and Day 90:

| Affected Non-Enclave Asset | Org | Inherited Scope | First Phase | Hops | Shortest Transitive Path |
| --- | --- | --- | --- | ---: | --- |
| `tgt-ml-feature-store` | `target` | `ePHI` | `day_30` | 3 | `acq-ephi-claims-db -> tgt-analytics-vpc -> tgt-bi-reporting -> tgt-ml-feature-store` |
| `tgt-dev-sandbox` | `target` | `ePHI` | `day_30` | 2 | `acq-ephi-claims-db -> tgt-analytics-vpc -> tgt-dev-sandbox` |
| `acq-erp-finance` | `acquirer` | `ePHI` & `CDE` | `day_30` / `day_90` | 2 / 1 | `tgt-ephi-intake-svc -> acq-corp-app-hub -> acq-erp-finance` (plus `tgt-cde-billing-core`) |
| `acq-hr-workday-sync` | `acquirer` | `CDE` | `day_30` | 3 | `acq-cde-ledger -> tgt-billing-api -> tgt-crm-sync -> acq-hr-workday-sync` |
| `tgt-vendor-dmz` | `target` | `ePHI` | `day_90` | 2 | `tgt-ephi-intake-svc -> acq-corp-app-hub -> tgt-vendor-dmz` |

## 2. Posture comparison and the v0.1.0 war story

In `v0.1.0`, `build_adjacency()` treated `telemetry_readonly` and `log_forwarding` links as bidirectional lateral-movement edges alongside `vpc_peering` and `ad_forest_trust`. That single graph modeling mistake caused benign syslog and audit-metadata exports to `acq-siem-collector`, `acq-audit-vault`, `tgt-log-relay`, and `tgt-metrics-prom` to fabricate **+17 false-positive bleed assets** (flagging **7/7 benign SIEM assets**) and inject `3` phantom internet-to-crown-jewel paths traversing backwards out of SIEM relays.

Commit `a0d1a1c` restricted lateral movement and scope bleed to directed write, peering, federation, and replication edges (`include_readonly_links=False`), added `compare_integration_postures()`, and pinned the fix with `test_v010_regression_readonly_links_produce_zero_siem_false_positives`. Results from `docs/experiments/exp2_posture_and_v010_war_story.json`:

| Posture | Active Links | Blocked | Bleed Assets | PrivEsc | Inet->CJ | SIEM FPs | Gate |
| --- | ---: | ---: | ---: | ---: | ---: | ---: | --- |
| `standalone_dd` | 16 | 0 | 0 | 0 | 0 | 0 | `PASS` |
| `naive_v010_unfiltered` | 46 | 0 | 31 | 16 | 15 | 7 | `FAIL` |
| `directed_day90_unsegmented` | 46 | 0 | 14 | 16 | 12 | 0 | `FAIL` |
| `zero_trust_gated` | 32 | 14 | 0 | 0 | 0 | 0 | `PASS` |

## 3. Hop-depth sensitivity: why 1-hop reviews miss transitive risk

Sweeping `max_hop_depth` from `1` to `6` on Day-90 links (`docs/experiments/exp3_hop_depth_sensitivity.json`) proves that direct neighbor checklists miss most post-close exposure:

| Max Hop Depth | Bleed Assets | ePHI Bleed | CDE Bleed | PrivEsc Paths | Inet->CJ Paths | Total Attack Paths |
| ---: | ---: | ---: | ---: | ---: | ---: | ---: |
| 1 | 5 | 3 | 2 | 4 | 2 | 6 |
| 2 | 12 | 9 | 4 | 10 | 7 | 17 |
| 3 | 14 | 10 | 5 | 15 | 11 | 26 |
| 4 | 14 | 10 | 5 | 16 | 12 | 28 |
| 5 | 14 | 10 | 5 | 16 | 12 | 28 |
| 6 | 14 | 10 | 5 | 16 | 12 | 28 |

## 4. Top chokepoint integration links

Ranking all 30 proposed links by enabled scope-bleed findings plus attack paths (`docs/experiments/exp4_link_chokepoint_ranking.json`) isolates the highest-leverage remediation targets (`18` of `30` proposed links participate in at least one exposure):

| Link ID | Phase | Link Type | Route | Bleed Enabled | Paths Enabled | Total Exposures |
| --- | --- | --- | --- | ---: | ---: | ---: |
| `lnk-d1-01` | `day_1` | `ad_forest_trust` | `tgt-ad-legacy <-> acq-ad-forest-root` | 0 | 12 | 12 |
| `lnk-d1-02` | `day_1` | `sso_federation` | `tgt-helpdesk-portal -> acq-iam-broker` | 0 | 7 | 7 |
| `lnk-d90-07` | `day_90` | `ad_forest_trust` | `tgt-ldap-directory <-> tgt-ad-legacy` | 0 | 7 | 7 |
| `lnk-d1-05` | `day_1` | `sso_federation` | `acq-iam-broker -> acq-pam-vault` | 0 | 6 | 6 |
| `lnk-d30-02` | `day_30` | `api_write` | `acq-cde-ledger <-> tgt-billing-api` | 4 | 2 | 6 |
| `lnk-d90-05` | `day_90` | `ad_forest_trust` | `acq-ad-forest-root -> acq-pki-root-ca` | 0 | 6 | 6 |
| `lnk-d1-04` | `day_1` | `api_write` | `tgt-remote-vpn -> tgt-ad-legacy` | 0 | 5 | 5 |

## Architecture and visual evidence

<p align="center">
  <img src="docs/architecture.svg" alt="M&A Security Integration Ledger pipeline architecture" width="100%">
</p>

<p align="center">
  <img src="docs/charts/phased_bleed_and_paths.png" alt="Phased exposure growth and top chokepoint links" width="100%">
</p>

<p align="center">
  <img src="docs/charts/posture_and_hop_sweep.png" alt="Posture comparison and hop-depth sensitivity sweep" width="100%">
</p>

<p align="center">
  <img src="docs/screenshots/ma_report_preview.png" alt="Executive posture report preview" width="100%">
</p>

### Live terminal replay

Captured directly from real CLI stdout (`tools/record_demo.py`, manifest at `docs/video/manifest.json`, downloadable MP4 at [docs/demo.mp4](docs/demo.mp4)):

<p align="center">
  <img src="docs/demo.gif" alt="CLI terminal replay GIF" width="100%">
</p>

Explore all four experiments interactively without any external CDN at [https://DivyaSekar123.github.io/ma-security-integration-ledger/](https://DivyaSekar123.github.io/ma-security-integration-ledger/) (`docs/index.html`).

## Awkward cases and what this cannot measure

- **Dual-scope bleed convergence:** `acq-erp-finance` starts with `SOX` scope only, inherits `ePHI` on Day 30 via `tgt-ephi-intake-svc -> acq-corp-app-hub -> acq-erp-finance`, and inherits `CDE` on Day 90 via `tgt-cde-billing-core -> acq-erp-finance`. That is why `10` ePHI + `5` CDE bleed findings map to `14` unique non-enclave assets rather than `15`.
- **Unredacted SIEM log streams:** Excluding `log_forwarding` and `telemetry_readonly` from lateral movement eliminates false positives on scrubbed syslog pipelines, but if a collector ingests unredacted PANs or raw PHI, it must be typed as `db_replication` or `api_write` in the corpus.
- **Static topology boundary (see [ADR-005](docs/adr/ADR-005-measurement-boundary-and-static-topology-limits.md)):** This ledger analyzes declared assets and proposed links only. It cannot detect shadow IT, undocumented firewall rules, live East-West packet flows, host-level CVE exploitability, or dollar-denominated FAIR breach loss.

## Repository layout and CLI exit codes

| Path | Role |
| --- | --- |
| `src/ma_ledger/` | Modular core: `models.py`, `config.py`, `fixtures.py`, `adapter.py`, `engine.py`, `store.py`, `cli.py` |
| `configs/policy.json` | Strict gate limits (`0` bleed, `0` priv-esc, `0` inet-to-CJ, `max_hop_depth=5`) |
| `data/` | Committed 48-asset corpus (`ma_integration_corpus.json`) and SQLite schema (`ma_ledger_schema.sql`) |
| `scripts/` | Offline shell gate (`verify_offline.sh`) and analytical SQL queries (`query_ma_ledger.sql`) |
| `tests/` | 5 test modules (85 property-named tests, including v0.1.0 regression guard) |
| `experiments/run_all.py` | Four deterministic experiments writing JSON receipts to `docs/experiments/` |
| `tools/` | Offline lint, repo hygiene, AST coverage runner, receipts verifier, and visual renderers |
| `docs/` | 5 ADRs, SVGs, high-DPI charts, report screenshot, terminal GIF/MP4, zero-CDN Explorer |

| Exit Code | Meaning |
| --- | --- |
| `0` | Audit completed cleanly (advisory run, or `--strict` passed all thresholds) |
| `1` | `--strict` policy gate failed (scope bleed, privilege escalation, or internet-to-crown-jewel exceeded limits) |
| `2` | Input validation or file error (`ValueError` raised by strict wire adapter or policy loader) |

## Tech stack and Architecture Decision Records

| Layer | Choice | Project-Specific Reason |
| --- | --- | --- |
| Core Engine | Python 3.11+ stdlib (`collections.deque`, `dataclasses`) | Zero external runtime deps; deterministic shortest-hop BFS in air-gapped deal rooms |
| Persistence | Local SQLite (`data/ma_ledger_schema.sql`) | Portable `.sqlite3` audit ledger with 3 analytical views queryable via standard SQL |
| Validation | Strict offline wire adapter (`adapter.py`) | Rejects dangling endpoints, self-loops, and bad enums with exit code 2 before graphing |
| Packaging & CI | `Makefile`, `verify.bat`, `Dockerfile`, GitHub Actions | Cross-platform offline verification across Python 3.11, 3.12, and 3.13 |
| Explorer | Zero-CDN `docs/index.html` + `docs/.nojekyll` | Self-contained interactive GitHub Pages dashboard with embedded experiment receipts |

- [ADR-001: Transitive Integration Graph over Standalone Checklists](docs/adr/ADR-001-transitive-integration-graph-over-standalone-checklists.md)
- [ADR-002: Deterministic Stdlib BFS and SQLite over Neo4j or Cloud SIEM](docs/adr/ADR-002-deterministic-bfs-and-sqlite-over-neo4j-or-cloud-siem.md)
- [ADR-003: Strict Offline Corpus Wire Adapter Contract](docs/adr/ADR-003-offline-corpus-wire-adapter-contract.md)
- [ADR-004: Directed Write/Peering Traversal and Opt-In Strict CI Gate](docs/adr/ADR-004-directed-write-peering-traversal-and-strict-ci-gate.md)
- [ADR-005: Measurement Boundary and Static Topology Limits](docs/adr/ADR-005-measurement-boundary-and-static-topology-limits.md)

## Reproducing experiments, receipts, and visuals

```bash
make experiments   # Regenerate docs/experiments/exp1..exp4.json
make receipts      # Recompute docs/metrics.json and verify README anchors
make charts        # Regenerate SVGs, high-DPI charts, screenshot, social preview, Explorer
make demo          # Recapture real CLI stdout to docs/demo.gif and docs/demo.mp4
```

## The Pivot (intentionally out of scope)

Automated Terraform/AWS Transit Gateway and Azure AD B2B ingestion is intentionally excluded from `v1.0.0` to keep the ledger deterministic and credential-free. **Trigger condition:** build an offline Terraform plan + Entra ID export adapter once a deal team needs to validate more than 500 cross-account peering rules or automated weekly post-close drift diffs in CI.
