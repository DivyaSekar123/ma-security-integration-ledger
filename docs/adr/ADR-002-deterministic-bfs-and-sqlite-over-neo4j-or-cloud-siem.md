# ADR-002: Deterministic Stdlib BFS and SQLite over Neo4j or Cloud SIEM

## Status
Accepted

## Context
Attack-path analysis tools frequently require graph databases (Neo4j, Neptune), cloud CSPM connectors, or live Active Directory BloodHound collectors. Those platforms add operational overhead, credential exposure, non-deterministic query plans, and network dependencies that prevent M&A integration review gates from running inside air-gapped deal rooms or CI pipelines.

## Decision
Implement the graph traversal engine entirely in Python 3.11+ standard library (`collections.deque`, `dataclasses`, `json`) and persist audit snapshots to local SQLite (`data/ma_ledger_schema.sql`) with three pre-defined analytical views (`v_scope_bleed_by_phase`, `v_cross_org_attack_paths`, `v_high_risk_integration_links`).

## Consequences
- **Positive:** Zero external runtime dependencies, deterministic shortest-hop ordering across Python 3.11/3.12/3.13, sub-second test and CLI execution, and portable `.sqlite3` audit artifacts that compliance officers can query with standard SQL (`scripts/query_ma_ledger.sql`).
- **Negative:** Does not scale to 10-million-node real-time cloud telemetry graphs without moving to a dedicated graph store; intentionally scoped to M&A enclave and integration-link topologies (tens to thousands of nodes).
