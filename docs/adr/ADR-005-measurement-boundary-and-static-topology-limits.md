# ADR-005: Measurement Boundary and Static Topology Limits

## Status
Accepted

## Context
Every static security graph analyzer has structural blind spots. Overclaiming runtime exploitability or legal compliance coverage from a static architecture ledger misleads M&A integration committees.

## Decision
Document explicit measurement boundaries in both this ADR and the repository README:
1. **Static declared topology only:** The ledger evaluates declared assets and proposed integration links; it does not discover shadow IT, undocumented firewall rules, or runtime East-West traffic.
2. **No exploitability or patch-level modeling:** A transitive path proves architectural reachability under proposed trust/network links, not that a specific CVE is currently exploitable on the host.
3. **Finite corpus resolution floors:** On 36 non-enclave assets, the minimum detectable non-zero scope-bleed rate is `1/36` (`2.78%`). On 7 `siem_ops` assets, a `0` false-positive count carries a `1/7` (`14.29%`) resolution floor.
4. **No financial loss quantification:** Unlike FAIR ALE models, this ledger counts affected regulated assets and attack paths rather than dollar-denominated breach cost.

## Consequences
- **Positive:** Integration teams know exactly what a green `--zero-trust --strict` gate certifies (zero declared transitive bleed or cross-org Tier-0 paths) and what still requires runtime validation (packet capture, EDR telemetry, penetration testing).
- **Negative:** Cannot replace post-cutover network validation or qualified QSA/HIPAA legal sign-off.
