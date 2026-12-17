"""Core immutable data models for M&A assets, integration links, and audit findings."""
from __future__ import annotations

from dataclasses import dataclass, field


VALID_ORGS = ("acquirer", "target")
VALID_PHASES = ("baseline", "day_1", "day_30", "day_90")
PHASE_ORDER = {phase: idx for idx, phase in enumerate(VALID_PHASES)}
VALID_LINK_TYPES = (
    "vpc_peering",
    "ad_forest_trust",
    "sso_federation",
    "api_write",
    "db_replication",
    "telemetry_readonly",
    "log_forwarding",
)
VALID_DIRECTIONS = ("unidirectional", "bidirectional")
VALID_SCOPES = ("ePHI", "CDE", "PII", "SOX", "NONE")
VALID_CRITICALITIES = ("critical", "high", "medium", "low")


@dataclass(frozen=True)
class Asset:
    """Single acquirer or target system evaluated before and after M&A integration."""

    asset_id: str
    org: str
    name: str
    zone: str
    regulated_scopes: tuple[str, ...]
    internet_facing: bool
    mfa_enforced: bool
    privileged_tier: int
    legacy_auth_enabled: bool
    criticality: str
    baseline_risk_score: float


@dataclass(frozen=True)
class IntegrationLink:
    """Network, identity, replication, or telemetry edge connecting two assets."""

    link_id: str
    source_id: str
    target_id: str
    phase: str
    link_type: str
    direction: str
    authenticated: bool
    mfa_gated: bool
    segmentation_enforced: bool
    description: str


@dataclass(frozen=True)
class ScopeBleedFinding:
    """Non-enclave asset inheriting regulated ePHI or CDE scope via transitive links."""

    asset_id: str
    org: str
    original_scopes: tuple[str, ...]
    bleed_scope: str
    via_phase: str
    hop_count: int
    shortest_path: tuple[str, ...]
    link_ids: tuple[str, ...]


@dataclass(frozen=True)
class TransitivePath:
    """Multi-hop cross-organization privilege escalation or crown-jewel attack path."""

    path_id: str
    phase: str
    hazard_type: str
    entry_asset_id: str
    target_asset_id: str
    regulated_scope: str
    hop_count: int
    risk_score: float
    hops: tuple[str, ...]
    link_ids: tuple[str, ...]
    remediation: str


@dataclass(frozen=True)
class PhaseSummary:
    """Aggregated security exposure metrics at a specific M&A integration phase."""

    phase: str
    total_assets: int
    active_links: int
    scope_bleed_assets: int
    ephi_bleed_count: int
    cde_bleed_count: int
    priv_esc_paths: int
    internet_crown_jewel_paths: int
    total_transitive_paths: int
    readonly_telemetry_bleed_assets: int
    gate_passed: bool


@dataclass(frozen=True)
class PostureComparison:
    """Side-by-side posture metrics comparing standalone, v0.1.0, directed, and gated models."""

    posture: str
    phase_cutoff: str
    active_links: int
    blocked_links: int
    scope_bleed_assets: int
    ephi_bleed_count: int
    cde_bleed_count: int
    priv_esc_paths: int
    internet_crown_jewel_paths: int
    readonly_telemetry_fp_assets: int
    gate_passed: bool


@dataclass(frozen=True)
class AuditReport:
    """Complete M&A integration audit result across standalone and phased cutoffs."""

    phase_cutoff: str
    total_assets: int
    active_links: int
    scope_bleed_findings: tuple[ScopeBleedFinding, ...]
    transitive_paths: tuple[TransitivePath, ...]
    phase_summaries: dict[str, PhaseSummary] = field(default_factory=dict)
    posture_comparisons: tuple[PostureComparison, ...] = ()
    policy_violations: tuple[str, ...] = ()
    gate_passed: bool = True
