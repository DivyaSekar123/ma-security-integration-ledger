# ADR-004: Directed Write/Peering Traversal and Opt-In Strict CI Gate

## Status
Accepted

## Context
In `v0.1.0`, `build_adjacency()` treated `telemetry_readonly` and `log_forwarding` links as bidirectional lateral-movement edges alongside `vpc_peering` and `ad_forest_trust`. Running the Day-90 audit on the 48-asset corpus revealed that benign syslog and audit metadata exports to `acq-siem-collector`, `acq-audit-vault`, `tgt-log-relay`, and `tgt-metrics-prom` inflated scope bleed from `14` to `31` assets (`+17` false-positive bleed assets, flagging `7/7` benign `siem_ops` assets) and injected `3` phantom internet-to-crown-jewel paths traversing backwards out of SIEM relays.

## Decision
1. Exclude `telemetry_readonly` and `log_forwarding` from lateral-movement and scope-bleed adjacency by default (`include_readonly_links=False`), restricting traversal to directed `vpc_peering`, `ad_forest_trust`, `sso_federation`, `api_write`, and `db_replication` edges (honoring `direction="bidirectional"` only on explicitly bidirectional links).
2. Retain `include_readonly_links=True` solely for regression testing (`test_v010_regression_readonly_links_produce_zero_siem_false_positives`) and posture comparison (`compare_integration_postures()`).
3. Keep `ma-ledger audit` advisory (exit 0) by default and require explicit `--strict` to fail CI (exit 1) when policy thresholds are exceeded.

## Consequences
- **Positive:** Eliminates all `7/7` benign SIEM/monitoring false positives (`0` SIEM FP, bounded by a `14.29%` resolution floor on the 7-asset `siem_ops` pool) while preserving 100% recall on true unsegmented peering, AD trust, SSO, API write, and DB replication hazards.
- **Negative:** Assumes read-only telemetry and syslog pipelines are properly stripped of raw `ePHI`/`CDE` payloads and cannot be abused for reverse command execution. If an actual log collector ingests unredacted PANs or PHI, that link should be classified as `db_replication` or `api_write` rather than `log_forwarding`.
