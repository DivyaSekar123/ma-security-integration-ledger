"""Transitive graph engine for M&A regulatory scope bleed and privilege escalation."""
from __future__ import annotations

from collections import deque

from ma_ledger.config import LedgerPolicy
from ma_ledger.models import (
    Asset,
    AuditReport,
    IntegrationLink,
    PHASE_ORDER,
    PhaseSummary,
    PostureComparison,
    ScopeBleedFinding,
    TransitivePath,
    VALID_PHASES,
)

READONLY_LINK_TYPES = frozenset({"telemetry_readonly", "log_forwarding"})
TRAVERSABLE_LINK_TYPES = frozenset(
    {"vpc_peering", "ad_forest_trust", "sso_federation", "api_write", "db_replication"}
)


def filter_links_by_phase(
    links: tuple[IntegrationLink, ...],
    phase_cutoff: str,
) -> tuple[IntegrationLink, ...]:
    """Return all links active at or before the requested integration phase."""
    if phase_cutoff not in PHASE_ORDER:
        raise ValueError(f"Unknown phase_cutoff: {phase_cutoff}")
    cutoff_idx = PHASE_ORDER[phase_cutoff]
    return tuple(link for link in links if PHASE_ORDER[link.phase] <= cutoff_idx)


def is_link_blocked_by_zero_trust(
    link: IntegrationLink,
    asset_map: dict[str, Asset],
    policy: LedgerPolicy,
) -> bool:
    """Return True if a proposed integration link violates zero-trust gate controls."""
    if link.phase == "baseline":
        return False
    if link.link_type in READONLY_LINK_TYPES:
        return False
    if (
        policy.block_unsegmented_vpc_peering
        and link.link_type == "vpc_peering"
        and not link.segmentation_enforced
    ):
        return True
    if (
        policy.block_bidirectional_ad_trust
        and link.link_type == "ad_forest_trust"
        and link.direction == "bidirectional"
    ):
        return True
    src = asset_map[link.source_id]
    dst = asset_map[link.target_id]
    cross_org = src.org != dst.org
    if (
        policy.require_mfa_on_cross_org_federation
        and link.link_type == "sso_federation"
        and cross_org
        and not link.mfa_gated
    ):
        return True
    if link.link_type in {"api_write", "db_replication"} and not link.segmentation_enforced:
        return True
    return False


def build_adjacency(
    links: tuple[IntegrationLink, ...],
    include_readonly_links: bool = False,
) -> dict[str, list[tuple[str, IntegrationLink]]]:
    """Build directed adjacency graph; excludes read-only telemetry/logging by default."""
    graph: dict[str, list[tuple[str, IntegrationLink]]] = {}
    for link in links:
        if not include_readonly_links and link.link_type in READONLY_LINK_TYPES:
            continue
        graph.setdefault(link.source_id, []).append((link.target_id, link))
        if link.direction == "bidirectional":
            graph.setdefault(link.target_id, []).append((link.source_id, link))
        elif include_readonly_links and link.link_type in READONLY_LINK_TYPES:
            # Preserved solely to reproduce the v0.1.0 bug in regression tests and posture runs
            graph.setdefault(link.target_id, []).append((link.source_id, link))
    return graph


def find_scope_bleed(
    assets: tuple[Asset, ...],
    links: tuple[IntegrationLink, ...],
    phase_cutoff: str,
    policy: LedgerPolicy,
    include_readonly_links: bool = False,
    enforce_zero_trust: bool = False,
) -> tuple[ScopeBleedFinding, ...]:
    """BFS from regulated ePHI/CDE enclaves to find non-enclave assets inheriting scope bleed."""
    asset_map = {asset.asset_id: asset for asset in assets}
    active_links = filter_links_by_phase(links, phase_cutoff)
    if enforce_zero_trust:
        active_links = tuple(
            lnk for lnk in active_links
            if not is_link_blocked_by_zero_trust(lnk, asset_map, policy)
        )
    graph = build_adjacency(active_links, include_readonly_links=include_readonly_links)
    findings: list[ScopeBleedFinding] = []

    for scope in policy.regulated_bleed_scopes:
        enclave_ids = {
            asset.asset_id for asset in assets if scope in asset.regulated_scopes
        }
        best_for_asset: dict[str, tuple[tuple[str, ...], tuple[str, ...], str]] = {}

        for seed_id in sorted(enclave_ids):
            queue: deque[tuple[str, tuple[str, ...], tuple[str, ...], str]] = deque()
            queue.append((seed_id, (seed_id,), (), "baseline"))
            visited = {seed_id}

            while queue:
                curr, path, used_links, max_phase = queue.popleft()
                if len(used_links) >= policy.max_hop_depth:
                    continue
                for nxt, link in graph.get(curr, []):
                    if nxt in visited:
                        continue
                    visited.add(nxt)
                    next_path = path + (nxt,)
                    next_links = used_links + (link.link_id,)
                    next_phase = (
                        link.phase
                        if PHASE_ORDER[link.phase] > PHASE_ORDER[max_phase]
                        else max_phase
                    )
                    if nxt not in enclave_ids:
                        existing = best_for_asset.get(nxt)
                        if existing is None or len(next_links) < len(existing[1]):
                            best_for_asset[nxt] = (next_path, next_links, next_phase)
                    queue.append((nxt, next_path, next_links, next_phase))

        for asset_id in sorted(best_for_asset):
            path, used_links, via_phase = best_for_asset[asset_id]
            asset = asset_map[asset_id]
            findings.append(
                ScopeBleedFinding(
                    asset_id=asset_id,
                    org=asset.org,
                    original_scopes=asset.regulated_scopes,
                    bleed_scope=scope,
                    via_phase=via_phase,
                    hop_count=len(used_links),
                    shortest_path=path,
                    link_ids=used_links,
                )
            )
    return tuple(findings)


def find_transitive_attack_paths(
    assets: tuple[Asset, ...],
    links: tuple[IntegrationLink, ...],
    phase_cutoff: str,
    policy: LedgerPolicy,
    include_readonly_links: bool = False,
    enforce_zero_trust: bool = False,
) -> tuple[TransitivePath, ...]:
    """Identify cross-org privilege escalation and internet-to-crown-jewel attack paths."""
    asset_map = {asset.asset_id: asset for asset in assets}
    active_links = filter_links_by_phase(links, phase_cutoff)
    if enforce_zero_trust:
        active_links = tuple(
            lnk for lnk in active_links
            if not is_link_blocked_by_zero_trust(lnk, asset_map, policy)
        )
    graph = build_adjacency(active_links, include_readonly_links=include_readonly_links)
    paths: list[TransitivePath] = []
    seen_keys: set[tuple[str, str, str]] = set()
    counter = 1

    # 1. Shared-trust privilege escalation: legacy/non-MFA asset -> opposite-org Tier-0 asset
    priv_entries = sorted(
        a.asset_id for a in assets if (a.legacy_auth_enabled or not a.mfa_enforced)
    )
    for entry_id in priv_entries:
        entry_asset = asset_map[entry_id]
        queue: deque[tuple[str, tuple[str, ...], tuple[str, ...], str]] = deque()
        queue.append((entry_id, (entry_id,), (), "baseline"))
        visited = {entry_id}
        while queue:
            curr, hops, used_links, max_phase = queue.popleft()
            if len(used_links) >= policy.max_hop_depth:
                continue
            for nxt, link in graph.get(curr, []):
                if nxt in visited:
                    continue
                visited.add(nxt)
                next_hops = hops + (nxt,)
                next_links = used_links + (link.link_id,)
                next_phase = (
                    link.phase
                    if PHASE_ORDER[link.phase] > PHASE_ORDER[max_phase]
                    else max_phase
                )
                target_asset = asset_map[nxt]
                if target_asset.privileged_tier == 0 and target_asset.org != entry_asset.org:
                    key = ("privilege_escalation", entry_id, nxt)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        score = round(min(100.0, 88.0 - 4.0 * (len(next_links) - 1)), 2)
                        paths.append(
                            TransitivePath(
                                path_id=f"P-{counter:03d}",
                                phase=next_phase,
                                hazard_type="privilege_escalation",
                                entry_asset_id=entry_id,
                                target_asset_id=nxt,
                                regulated_scope="TIER0",
                                hop_count=len(next_links),
                                risk_score=score,
                                hops=next_hops,
                                link_ids=next_links,
                                remediation=(
                                    "Enforce MFA and disable bidirectional cross-org AD/SSO trust"
                                ),
                            )
                        )
                        counter += 1
                queue.append((nxt, next_hops, next_links, next_phase))

    # 2. Internet-to-crown-jewel paths across integration links
    internet_entries = sorted(a.asset_id for a in assets if a.internet_facing)
    for entry_id in internet_entries:
        queue = deque([(entry_id, (entry_id,), (), "baseline")])
        visited = {entry_id}
        while queue:
            curr, hops, used_links, max_phase = queue.popleft()
            if len(used_links) >= policy.max_hop_depth:
                continue
            for nxt, link in graph.get(curr, []):
                if nxt in visited:
                    continue
                visited.add(nxt)
                next_hops = hops + (nxt,)
                next_links = used_links + (link.link_id,)
                next_phase = (
                    link.phase
                    if PHASE_ORDER[link.phase] > PHASE_ORDER[max_phase]
                    else max_phase
                )
                target_asset = asset_map[nxt]
                is_crown = (
                    target_asset.privileged_tier == 0
                    or any(
                        s in policy.regulated_bleed_scopes for s in target_asset.regulated_scopes
                    )
                )
                if is_crown and next_phase != "baseline":
                    scope = (
                        "ePHI"
                        if "ePHI" in target_asset.regulated_scopes
                        else "CDE"
                        if "CDE" in target_asset.regulated_scopes
                        else "TIER0"
                    )
                    key = ("internet_to_crown_jewel", entry_id, nxt)
                    if key not in seen_keys:
                        seen_keys.add(key)
                        score = round(min(100.0, 95.0 - 3.5 * (len(next_links) - 1)), 2)
                        paths.append(
                            TransitivePath(
                                path_id=f"P-{counter:03d}",
                                phase=next_phase,
                                hazard_type="internet_to_crown_jewel",
                                entry_asset_id=entry_id,
                                target_asset_id=nxt,
                                regulated_scope=scope,
                                hop_count=len(next_links),
                                risk_score=score,
                                hops=next_hops,
                                link_ids=next_links,
                                remediation=(
                                    "Segment internet-facing DMZ from cross-org peering and IAM"
                                ),
                            )
                        )
                        counter += 1
                queue.append((nxt, next_hops, next_links, next_phase))

    return tuple(paths)


def summarize_phase(
    assets: tuple[Asset, ...],
    links: tuple[IntegrationLink, ...],
    phase_cutoff: str,
    policy: LedgerPolicy,
    include_readonly_links: bool = False,
    enforce_zero_trust: bool = False,
) -> tuple[PhaseSummary, tuple[ScopeBleedFinding, ...], tuple[TransitivePath, ...]]:
    """Compute PhaseSummary, scope-bleed findings, and attack paths for one phase cutoff."""
    asset_map = {asset.asset_id: asset for asset in assets}
    active_links = filter_links_by_phase(links, phase_cutoff)
    effective_links = (
        tuple(
            lnk for lnk in active_links
            if not is_link_blocked_by_zero_trust(lnk, asset_map, policy)
        )
        if enforce_zero_trust
        else active_links
    )
    bleed = find_scope_bleed(
        assets,
        links,
        phase_cutoff,
        policy,
        include_readonly_links=include_readonly_links,
        enforce_zero_trust=enforce_zero_trust,
    )
    paths = find_transitive_attack_paths(
        assets,
        links,
        phase_cutoff,
        policy,
        include_readonly_links=include_readonly_links,
        enforce_zero_trust=enforce_zero_trust,
    )

    unique_bleed_assets = {item.asset_id for item in bleed}
    ephi_bleed = {item.asset_id for item in bleed if item.bleed_scope == "ePHI"}
    cde_bleed = {item.asset_id for item in bleed if item.bleed_scope == "CDE"}
    readonly_bleed = {
        item.asset_id for item in bleed if asset_map[item.asset_id].zone == "siem_ops"
    }
    priv_esc = [p for p in paths if p.hazard_type == "privilege_escalation"]
    inet_cj = [p for p in paths if p.hazard_type == "internet_to_crown_jewel"]

    gate_passed = (
        len(unique_bleed_assets) <= policy.max_scope_bleed_assets
        and len(priv_esc) <= policy.max_priv_esc_paths
        and len(inet_cj) <= policy.max_internet_to_crown_jewel_paths
    )
    summary = PhaseSummary(
        phase=phase_cutoff,
        total_assets=len(assets),
        active_links=len(effective_links),
        scope_bleed_assets=len(unique_bleed_assets),
        ephi_bleed_count=len(ephi_bleed),
        cde_bleed_count=len(cde_bleed),
        priv_esc_paths=len(priv_esc),
        internet_crown_jewel_paths=len(inet_cj),
        total_transitive_paths=len(paths),
        readonly_telemetry_bleed_assets=len(readonly_bleed),
        gate_passed=gate_passed,
    )
    return summary, bleed, paths


def compare_integration_postures(
    assets: tuple[Asset, ...],
    links: tuple[IntegrationLink, ...],
    policy: LedgerPolicy,
) -> tuple[PostureComparison, ...]:
    """Compare standalone DD, v0.1.0 naive, directed Day-90, and zero-trust gated postures."""
    total_day90_links = len(filter_links_by_phase(links, "day_90"))
    configs = (
        ("standalone_dd", "baseline", False, False),
        ("naive_v010_unfiltered", "day_90", True, False),
        ("directed_day90_unsegmented", "day_90", False, False),
        ("zero_trust_gated", "day_90", False, True),
    )
    results: list[PostureComparison] = []
    for name, phase, inc_ro, enforce_zt in configs:
        summary, _, _ = summarize_phase(
            assets,
            links,
            phase,
            policy,
            include_readonly_links=inc_ro,
            enforce_zero_trust=enforce_zt,
        )
        blocked = (total_day90_links - summary.active_links) if enforce_zt else 0
        results.append(
            PostureComparison(
                posture=name,
                phase_cutoff=phase,
                active_links=summary.active_links,
                blocked_links=blocked,
                scope_bleed_assets=summary.scope_bleed_assets,
                ephi_bleed_count=summary.ephi_bleed_count,
                cde_bleed_count=summary.cde_bleed_count,
                priv_esc_paths=summary.priv_esc_paths,
                internet_crown_jewel_paths=summary.internet_crown_jewel_paths,
                readonly_telemetry_fp_assets=summary.readonly_telemetry_bleed_assets,
                gate_passed=summary.gate_passed,
            )
        )
    return tuple(results)


def run_integration_audit(
    assets: tuple[Asset, ...],
    links: tuple[IntegrationLink, ...],
    policy: LedgerPolicy,
    phase_cutoff: str = "day_90",
    include_readonly_links: bool = False,
    enforce_zero_trust: bool = False,
) -> AuditReport:
    """Run full phased M&A integration audit up to phase_cutoff."""
    phase_summaries: dict[str, PhaseSummary] = {}
    selected_bleed: tuple[ScopeBleedFinding, ...] = ()
    selected_paths: tuple[TransitivePath, ...] = ()

    for phase in VALID_PHASES:
        summary, bleed, paths = summarize_phase(
            assets,
            links,
            phase,
            policy,
            include_readonly_links=include_readonly_links,
            enforce_zero_trust=enforce_zero_trust,
        )
        phase_summaries[phase] = summary
        if phase == phase_cutoff:
            selected_bleed = bleed
            selected_paths = paths

    target_summary = phase_summaries[phase_cutoff]
    violations: list[str] = []
    if target_summary.scope_bleed_assets > policy.max_scope_bleed_assets:
        violations.append(
            f"Scope bleed affects {target_summary.scope_bleed_assets} assets "
            f"(limit {policy.max_scope_bleed_assets})"
        )
    if target_summary.priv_esc_paths > policy.max_priv_esc_paths:
        violations.append(
            f"Shared-trust privilege escalation found {target_summary.priv_esc_paths} paths "
            f"(limit {policy.max_priv_esc_paths})"
        )
    if target_summary.internet_crown_jewel_paths > policy.max_internet_to_crown_jewel_paths:
        violations.append(
            f"Internet-to-crown-jewel found {target_summary.internet_crown_jewel_paths} paths "
            f"(limit {policy.max_internet_to_crown_jewel_paths})"
        )

    postures = compare_integration_postures(assets, links, policy)
    return AuditReport(
        phase_cutoff=phase_cutoff,
        total_assets=len(assets),
        active_links=target_summary.active_links,
        scope_bleed_findings=selected_bleed,
        transitive_paths=selected_paths,
        phase_summaries=phase_summaries,
        posture_comparisons=postures,
        policy_violations=tuple(violations),
        gate_passed=target_summary.gate_passed,
    )
