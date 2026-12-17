-- SQLite schema and analytical views for ma-security-integration-ledger

CREATE TABLE IF NOT EXISTS assets (
    asset_id TEXT PRIMARY KEY,
    org TEXT NOT NULL CHECK (org IN ('acquirer', 'target')),
    name TEXT NOT NULL,
    zone TEXT NOT NULL,
    regulated_scopes TEXT NOT NULL,
    internet_facing INTEGER NOT NULL CHECK (internet_facing IN (0, 1)),
    mfa_enforced INTEGER NOT NULL CHECK (mfa_enforced IN (0, 1)),
    privileged_tier INTEGER NOT NULL CHECK (privileged_tier IN (0, 1, 2)),
    legacy_auth_enabled INTEGER NOT NULL CHECK (legacy_auth_enabled IN (0, 1)),
    criticality TEXT NOT NULL,
    baseline_risk_score REAL NOT NULL
);

CREATE TABLE IF NOT EXISTS integration_links (
    link_id TEXT PRIMARY KEY,
    source_id TEXT NOT NULL REFERENCES assets(asset_id),
    target_id TEXT NOT NULL REFERENCES assets(asset_id),
    phase TEXT NOT NULL CHECK (phase IN ('baseline', 'day_1', 'day_30', 'day_90')),
    link_type TEXT NOT NULL,
    direction TEXT NOT NULL CHECK (direction IN ('unidirectional', 'bidirectional')),
    authenticated INTEGER NOT NULL CHECK (authenticated IN (0, 1)),
    mfa_gated INTEGER NOT NULL CHECK (mfa_gated IN (0, 1)),
    segmentation_enforced INTEGER NOT NULL CHECK (segmentation_enforced IN (0, 1)),
    description TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS scope_bleed_findings (
    finding_id INTEGER PRIMARY KEY AUTOINCREMENT,
    asset_id TEXT NOT NULL REFERENCES assets(asset_id),
    org TEXT NOT NULL,
    bleed_scope TEXT NOT NULL,
    via_phase TEXT NOT NULL,
    hop_count INTEGER NOT NULL,
    shortest_path TEXT NOT NULL,
    link_ids TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS transitive_paths (
    path_id TEXT PRIMARY KEY,
    phase TEXT NOT NULL,
    hazard_type TEXT NOT NULL,
    entry_asset_id TEXT NOT NULL REFERENCES assets(asset_id),
    target_asset_id TEXT NOT NULL REFERENCES assets(asset_id),
    regulated_scope TEXT NOT NULL,
    hop_count INTEGER NOT NULL,
    risk_score REAL NOT NULL,
    hops TEXT NOT NULL,
    link_ids TEXT NOT NULL,
    remediation TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_runs (
    run_id INTEGER PRIMARY KEY AUTOINCREMENT,
    phase_cutoff TEXT NOT NULL,
    total_assets INTEGER NOT NULL,
    active_links INTEGER NOT NULL,
    scope_bleed_assets INTEGER NOT NULL,
    ephi_bleed_count INTEGER NOT NULL,
    cde_bleed_count INTEGER NOT NULL,
    priv_esc_paths INTEGER NOT NULL,
    internet_crown_jewel_paths INTEGER NOT NULL,
    gate_passed INTEGER NOT NULL CHECK (gate_passed IN (0, 1))
);

CREATE VIEW IF NOT EXISTS v_scope_bleed_by_phase AS
SELECT
    via_phase,
    bleed_scope,
    org,
    COUNT(DISTINCT asset_id) AS affected_assets,
    MIN(hop_count) AS min_hops,
    MAX(hop_count) AS max_hops
FROM scope_bleed_findings
GROUP BY via_phase, bleed_scope, org
ORDER BY via_phase, bleed_scope, org;

CREATE VIEW IF NOT EXISTS v_cross_org_attack_paths AS
SELECT
    tp.path_id,
    tp.phase,
    tp.hazard_type,
    tp.entry_asset_id,
    a_entry.org AS entry_org,
    tp.target_asset_id,
    a_target.org AS target_org,
    tp.regulated_scope,
    tp.hop_count,
    tp.risk_score,
    tp.hops
FROM transitive_paths tp
JOIN assets a_entry ON a_entry.asset_id = tp.entry_asset_id
JOIN assets a_target ON a_target.asset_id = tp.target_asset_id
ORDER BY tp.risk_score DESC, tp.hop_count ASC;

CREATE VIEW IF NOT EXISTS v_high_risk_integration_links AS
SELECT
    il.link_id,
    il.phase,
    il.link_type,
    il.direction,
    il.source_id,
    s.org AS source_org,
    il.target_id,
    t.org AS target_org,
    il.mfa_gated,
    il.segmentation_enforced,
    COUNT(tp.path_id) AS paths_traversed
FROM integration_links il
JOIN assets s ON s.asset_id = il.source_id
JOIN assets t ON t.asset_id = il.target_id
LEFT JOIN transitive_paths tp ON instr(tp.link_ids, il.link_id) > 0
WHERE il.phase != 'baseline'
GROUP BY il.link_id
HAVING paths_traversed > 0
ORDER BY paths_traversed DESC, il.phase ASC;
