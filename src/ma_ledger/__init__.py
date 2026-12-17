"""M&A security integration ledger for transitive attack paths and regulatory scope bleed."""
from __future__ import annotations

from ma_ledger.config import LedgerPolicy, load_policy
from ma_ledger.engine import compare_integration_postures, run_integration_audit
from ma_ledger.models import (
    Asset,
    AuditReport,
    IntegrationLink,
    PhaseSummary,
    PostureComparison,
    ScopeBleedFinding,
    TransitivePath,
)

__version__ = "1.0.0"
__all__ = [
    "Asset",
    "AuditReport",
    "IntegrationLink",
    "LedgerPolicy",
    "PhaseSummary",
    "PostureComparison",
    "ScopeBleedFinding",
    "TransitivePath",
    "compare_integration_postures",
    "load_policy",
    "run_integration_audit",
]
