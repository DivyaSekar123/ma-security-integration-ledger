"""Strict offline wire adapter validating M&A asset and integration-link JSON payloads."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from ma_ledger.models import (
    Asset,
    IntegrationLink,
    VALID_CRITICALITIES,
    VALID_DIRECTIONS,
    VALID_LINK_TYPES,
    VALID_ORGS,
    VALID_PHASES,
    VALID_SCOPES,
)

REQUIRED_ASSET_FIELDS = (
    "asset_id",
    "org",
    "name",
    "zone",
    "regulated_scopes",
    "internet_facing",
    "mfa_enforced",
    "privileged_tier",
    "legacy_auth_enabled",
    "criticality",
    "baseline_risk_score",
)
REQUIRED_LINK_FIELDS = (
    "link_id",
    "source_id",
    "target_id",
    "phase",
    "link_type",
    "direction",
    "authenticated",
    "mfa_gated",
    "segmentation_enforced",
    "description",
)


def _require_bool(value: Any, field_name: str, item_id: str) -> bool:
    if not isinstance(value, bool):
        raise ValueError(f"{item_id}: field '{field_name}' must be a boolean")
    return value


def parse_assets(raw_assets: Any) -> tuple[Asset, ...]:
    """Validate and deserialize asset records from a JSON list."""
    if not isinstance(raw_assets, list) or not raw_assets:
        raise ValueError("Corpus 'assets' must be a non-empty list")

    assets: list[Asset] = []
    seen_ids: set[str] = set()
    for idx, entry in enumerate(raw_assets):
        if not isinstance(entry, dict):
            raise ValueError(f"Asset at index {idx} must be an object")
        for field_name in REQUIRED_ASSET_FIELDS:
            if field_name not in entry:
                raise ValueError(f"Asset at index {idx} missing required field '{field_name}'")

        asset_id = str(entry["asset_id"]).strip()
        if not asset_id:
            raise ValueError(f"Asset at index {idx} has empty asset_id")
        if asset_id in seen_ids:
            raise ValueError(f"Duplicate asset_id: {asset_id}")
        seen_ids.add(asset_id)

        org = str(entry["org"])
        if org not in VALID_ORGS:
            raise ValueError(f"{asset_id}: invalid org '{org}'")

        scopes_raw = entry["regulated_scopes"]
        if not isinstance(scopes_raw, list) or not scopes_raw:
            raise ValueError(f"{asset_id}: regulated_scopes must be a non-empty list")
        scopes = tuple(str(scope) for scope in scopes_raw)
        for scope in scopes:
            if scope not in VALID_SCOPES:
                raise ValueError(f"{asset_id}: invalid regulated scope '{scope}'")

        tier = entry["privileged_tier"]
        if isinstance(tier, bool) or not isinstance(tier, int) or tier not in (0, 1, 2):
            raise ValueError(f"{asset_id}: privileged_tier must be integer 0, 1, or 2")

        criticality = str(entry["criticality"])
        if criticality not in VALID_CRITICALITIES:
            raise ValueError(f"{asset_id}: invalid criticality '{criticality}'")

        risk = entry["baseline_risk_score"]
        if isinstance(risk, bool) or not isinstance(risk, (int, float)):
            raise ValueError(f"{asset_id}: baseline_risk_score must be numeric")
        if not 0.0 <= float(risk) <= 100.0:
            raise ValueError(f"{asset_id}: baseline_risk_score must be between 0 and 100")

        assets.append(
            Asset(
                asset_id=asset_id,
                org=org,
                name=str(entry["name"]).strip(),
                zone=str(entry["zone"]).strip(),
                regulated_scopes=scopes,
                internet_facing=_require_bool(
                    entry["internet_facing"], "internet_facing", asset_id
                ),
                mfa_enforced=_require_bool(entry["mfa_enforced"], "mfa_enforced", asset_id),
                privileged_tier=tier,
                legacy_auth_enabled=_require_bool(
                    entry["legacy_auth_enabled"], "legacy_auth_enabled", asset_id
                ),
                criticality=criticality,
                baseline_risk_score=float(risk),
            )
        )
    return tuple(assets)


def parse_links(raw_links: Any, valid_asset_ids: set[str]) -> tuple[IntegrationLink, ...]:
    """Validate and deserialize integration links, rejecting dangling endpoints."""
    if not isinstance(raw_links, list):
        raise ValueError("Corpus 'links' must be a list")

    links: list[IntegrationLink] = []
    seen_ids: set[str] = set()
    for idx, entry in enumerate(raw_links):
        if not isinstance(entry, dict):
            raise ValueError(f"Link at index {idx} must be an object")
        for field_name in REQUIRED_LINK_FIELDS:
            if field_name not in entry:
                raise ValueError(f"Link at index {idx} missing required field '{field_name}'")

        link_id = str(entry["link_id"]).strip()
        if not link_id:
            raise ValueError(f"Link at index {idx} has empty link_id")
        if link_id in seen_ids:
            raise ValueError(f"Duplicate link_id: {link_id}")
        seen_ids.add(link_id)

        source_id = str(entry["source_id"])
        target_id = str(entry["target_id"])
        if source_id not in valid_asset_ids:
            raise ValueError(f"{link_id}: dangling source_id '{source_id}'")
        if target_id not in valid_asset_ids:
            raise ValueError(f"{link_id}: dangling target_id '{target_id}'")
        if source_id == target_id:
            raise ValueError(f"{link_id}: self-loop on '{source_id}' is not permitted")

        phase = str(entry["phase"])
        if phase not in VALID_PHASES:
            raise ValueError(f"{link_id}: invalid phase '{phase}'")

        link_type = str(entry["link_type"])
        if link_type not in VALID_LINK_TYPES:
            raise ValueError(f"{link_id}: invalid link_type '{link_type}'")

        direction = str(entry["direction"])
        if direction not in VALID_DIRECTIONS:
            raise ValueError(f"{link_id}: invalid direction '{direction}'")

        links.append(
            IntegrationLink(
                link_id=link_id,
                source_id=source_id,
                target_id=target_id,
                phase=phase,
                link_type=link_type,
                direction=direction,
                authenticated=_require_bool(entry["authenticated"], "authenticated", link_id),
                mfa_gated=_require_bool(entry["mfa_gated"], "mfa_gated", link_id),
                segmentation_enforced=_require_bool(
                    entry["segmentation_enforced"], "segmentation_enforced", link_id
                ),
                description=str(entry["description"]).strip(),
            )
        )
    return tuple(links)


def validate_corpus_payload(payload: Any) -> tuple[tuple[Asset, ...], tuple[IntegrationLink, ...]]:
    """Validate an in-memory corpus dictionary and return typed assets and links."""
    if not isinstance(payload, dict):
        raise ValueError("Corpus JSON root must be an object")
    if "assets" not in payload or "links" not in payload:
        raise ValueError("Corpus JSON must contain 'assets' and 'links' keys")
    assets = parse_assets(payload["assets"])
    asset_ids = {asset.asset_id for asset in assets}
    links = parse_links(payload["links"], asset_ids)
    return assets, links


def load_corpus(path: Path) -> tuple[tuple[Asset, ...], tuple[IntegrationLink, ...]]:
    """Read and validate an M&A corpus JSON file from disk."""
    if not path.exists():
        raise ValueError(f"Corpus file not found: {path}")
    try:
        payload = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise ValueError(f"Malformed corpus JSON in {path}: {exc}") from exc
    return validate_corpus_payload(payload)
