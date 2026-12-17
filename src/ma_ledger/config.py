"""Policy configuration loader and validator for M&A integration gates."""
from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path

from ma_ledger.models import VALID_SCOPES


DEFAULT_POLICY_PATH = Path(__file__).resolve().parents[2] / "configs" / "policy.json"


@dataclass(frozen=True)
class LedgerPolicy:
    """Thresholds and enforcement flags governing strict M&A integration gates."""

    policy_version: str = "1.0"
    max_scope_bleed_assets: int = 0
    max_priv_esc_paths: int = 0
    max_internet_to_crown_jewel_paths: int = 0
    max_hop_depth: int = 5
    regulated_bleed_scopes: tuple[str, ...] = ("ePHI", "CDE")
    block_unsegmented_vpc_peering: bool = True
    block_bidirectional_ad_trust: bool = True
    require_mfa_on_cross_org_federation: bool = True

    def __post_init__(self) -> None:
        if self.max_scope_bleed_assets < 0:
            raise ValueError("max_scope_bleed_assets must be >= 0")
        if self.max_priv_esc_paths < 0:
            raise ValueError("max_priv_esc_paths must be >= 0")
        if self.max_internet_to_crown_jewel_paths < 0:
            raise ValueError("max_internet_to_crown_jewel_paths must be >= 0")
        if not 1 <= self.max_hop_depth <= 10:
            raise ValueError("max_hop_depth must be between 1 and 10")
        if not self.regulated_bleed_scopes:
            raise ValueError("regulated_bleed_scopes must not be empty")
        for scope in self.regulated_bleed_scopes:
            if scope not in VALID_SCOPES or scope == "NONE":
                raise ValueError(f"Invalid regulated bleed scope: {scope}")


def load_policy(path: Path | None = None) -> LedgerPolicy:
    """Load and validate a LedgerPolicy JSON file."""
    target = path if path is not None else DEFAULT_POLICY_PATH
    if not target.exists():
        raise ValueError(f"Policy file not found: {target}")
    try:
        raw = json.loads(target.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed policy JSON in {target}: {exc}") from exc
    if not isinstance(raw, dict):
        raise ValueError("Policy JSON root must be an object")

    scopes_raw = raw.get("regulated_bleed_scopes", ["ePHI", "CDE"])
    if not isinstance(scopes_raw, list):
        raise ValueError("regulated_bleed_scopes must be a list")

    return LedgerPolicy(
        policy_version=str(raw.get("policy_version", "1.0")),
        max_scope_bleed_assets=int(raw.get("max_scope_bleed_assets", 0)),
        max_priv_esc_paths=int(raw.get("max_priv_esc_paths", 0)),
        max_internet_to_crown_jewel_paths=int(
            raw.get("max_internet_to_crown_jewel_paths", 0)
        ),
        max_hop_depth=int(raw.get("max_hop_depth", 5)),
        regulated_bleed_scopes=tuple(str(item) for item in scopes_raw),
        block_unsegmented_vpc_peering=bool(raw.get("block_unsegmented_vpc_peering", True)),
        block_bidirectional_ad_trust=bool(raw.get("block_bidirectional_ad_trust", True)),
        require_mfa_on_cross_org_federation=bool(
            raw.get("require_mfa_on_cross_org_federation", True)
        ),
    )
