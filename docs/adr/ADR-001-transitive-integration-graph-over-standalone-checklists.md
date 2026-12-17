# ADR-001: Transitive Integration Graph over Standalone Due-Diligence Checklists

## Status
Accepted

## Context
Traditional M&A security due diligence evaluates the acquiring company and the target company as two independent inventories using questionnaires, SOC 2 reports, and isolated penetration tests. In the committed 48-asset corpus (`24` Acquirer, `24` Target), both organizations pass standalone baseline evaluation cleanly (`0` cross-enclave `ePHI`/`CDE` scope bleed, `0` shared-trust privilege-escalation paths, `0` internet-to-crown-jewel chains).

However, post-close integration introduces network peering, Active Directory forest trusts, SSO federation, API writes, and database replication across organizational boundaries. These edges compose transitively across 2 to 5 hops in ways no standalone checklist can observe.

## Decision
Model M&A integration as a phased directed multigraph (`baseline`, `day_1`, `day_30`, `day_90`) and evaluate reachability with bounded breadth-first search (`max_hop_depth=5`) for:
1. Regulatory scope bleed (`ePHI` and `CDE` reaching non-enclave assets).
2. Shared-trust privilege escalation (legacy-auth or non-MFA assets reaching opposite-org Tier-0 identity or key infrastructure).
3. Internet-to-crown-jewel attack paths enabled by integration links.

## Consequences
- **Positive:** Exposes 14 non-enclave scope-bleed assets (`38.89%` of the 36 non-enclave estate), 16 privilege-escalation paths, and 12 internet-to-crown-jewel paths by Day 90, all of which read as zero during standalone due diligence.
- **Negative:** Requires maintaining a structured asset and proposed-link inventory before each integration wave (Day 1, Day 30, Day 90) rather than relying on PDF questionnaires.
