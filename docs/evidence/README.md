# Evidence

One folder per release or campaign. Every file is sanitized (no project numbers, SA emails,
endpoints, billing IDs) and listed in a `SHA256SUMS` where it is a snapshot. Negative and
inconclusive results are kept.

- [v0.1.0](v0.1.0/discovery-sources.md): discovery sources and public price snapshots.
- [v0.2.0](v0.2.0/README.md): offline IaC, IAM, lifecycle, FinOps and CI evidence (level S).
- [v0.3.0](v0.3.0/README.md): supply-chain locks and vulnerability scan (offline).
- [probe-b2-campaign](probe-b2-campaign/README.md): approval path on GitHub with a synthetic candidate (doc 78).
- [probe-v2-campaign](probe-v2-campaign/README.md): isolation of the container, probe version 2, stopped at IS.7 (doc 93).
- [probe-v3-campaign](probe-v3-campaign/README.md): isolation of the container, probe version 3, and V2.5, both passed (doc 96).
- [probe-v4-campaign](probe-v4-campaign/README.md): declared health check disabled, hidden values and isolation, probe version 4, all passed (doc 103).
- [resumption-2026-12-30](resumption-2026-12-30/README.md): gaps and backlog of the resumption analysis (doc 104).
- [window-e](window-e/README.md): database list and static analysis used to prepare that run (doc 102).
- [equivalence-0.5-01](equivalence-0.5-01/): local run of the 0.5-01 equivalence harness (doc 41):
  run record, CEC document and kit report, inventory, simulated adversarial results.
