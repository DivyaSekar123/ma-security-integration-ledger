# ADR-003: Strict Offline Corpus Wire Adapter Contract

## Status
Accepted

## Context
M&A integration inventories are assembled from multiple engineering teams (network, IAM, clinical/payments enclave owners) and exported from spreadsheets, CMDBs, or Terraform state. Silent defaults or skipped dangling links would hide real scope bleed and produce false-negative CI passes.

## Decision
Route all corpus ingestion through `ma_ledger.adapter.load_corpus` and `validate_corpus_payload` with strict schema enforcement:
- Reject missing required fields, empty IDs, duplicate `asset_id` or `link_id` values, self-loops, dangling `source_id`/`target_id` references, unknown enums (`org`, `phase`, `link_type`, `direction`, `regulated_scopes`, `criticality`), non-boolean flags, and out-of-range `privileged_tier` or `baseline_risk_score`.
- Raise `ValueError` on any violation and map it to CLI exit code `2` (`INPUT ERROR`), cleanly distinct from exit code `1` (strict policy gate failure) and exit code `0` (clean pass).

## Consequences
- **Positive:** CI pipelines and integration CABs immediately distinguish malformed CMDB exports (exit 2) from genuine security gate failures (exit 1).
- **Negative:** Upstream CMDB exporters must conform strictly to the JSON contract; partial or messy dumps cannot be silently coerced.
