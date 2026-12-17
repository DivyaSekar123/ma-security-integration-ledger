-- Analytical queries against exported ma-security-integration-ledger SQLite database

-- 1. Regulatory scope bleed (ePHI and CDE) by integration phase and organization
SELECT * FROM v_scope_bleed_by_phase;

-- 2. Top 10 highest-risk cross-organization transitive attack paths
SELECT
    path_id,
    phase,
    hazard_type,
    entry_asset_id,
    target_asset_id,
    hop_count,
    risk_score
FROM v_cross_org_attack_paths
LIMIT 10;

-- 3. Integration links traversed by the largest number of attack paths
SELECT
    link_id,
    phase,
    link_type,
    direction,
    source_id,
    target_id,
    paths_traversed
FROM v_high_risk_integration_links
LIMIT 10;
