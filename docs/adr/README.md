# Architecture decision records

Status values: **proposed** (awaiting the owner), **accepted** (owner decision recorded in
[../05-approvals.md](../05-approvals.md)), **accepted, conditional** (accepted with named spikes or
validations still required). Acceptance never authorizes a GCP action: gates do.

| ADR | Title | Status |
|---|---|---|
| [0001](0001-primary-architecture.md) | Serverless hybrid (Cloud Run + Cloud SQL + GCS) with a VM control | accepted, conditional (Q-04; spikes S-01..S-03) |
| [0002](0002-upstream-pinning.md) | Upstream pinned to a released tag by SHA | accepted (Q-01) |
| [0003](0003-project-isolation.md) | Control project and campaign project | accepted (Q-10), revised for no organization |
| [0004](0004-ducklake-on-gcs.md) | DuckLake catalog on Cloud SQL; data path on GCS decided by a spike | proposed (spike S-01, Q-06) |
| [0005](0005-orchestration-workflows.md) | Workflows + Cloud Run Jobs; GCS lease for exclusion | accepted, conditional (Q-04) |
| [0006](0006-network-without-nat.md) | Private Cloud SQL, no NAT, no public IP | accepted, conditional (Q-04; Q-14 open) |
| [0007](0007-workload-identity-federation.md) | WIF with impersonation, one SA per responsibility | accepted (brief §3); trust unvalidated until G-07 |
| [0008](0008-lifecycle-and-watchdog.md) | Lifecycle, independent cleanup and GCP-side watchdog | accepted (brief §5) |
| [0009](0009-hapi-not-healthcare-api.md) | Keep HAPI FHIR; Cloud Healthcare API not a substitute | accepted (Q-04) |
| [0010](0010-no-organization.md) | Design for an account without an organization | accepted (Q-03) |
| [0011](0011-reuse-with-provenance.md) | Reuse of cloud-neutral AWS components, with provenance | accepted (Q-05) |
| [0012](0012-budget-governance.md) | Cumulative budget, campaign limits and incident rule | accepted (Q-07, Q-08) |
| [0013](0013-lease-store.md) | Lease store: hybrid — Firestore lease, GCS create-only genesis records (doc 26); GCS-only lease kept as reference | accepted as direction (A-09); implementation offline, real validation pending |
| [0014](0014-s03-hapi-separate-service.md) | S-03 alternative A: HAPI FHIR as a separate Cloud Run service (amends 0001) | accepted as direction (A-11 §4); offline only; S-03 authenticated not authorized |
| [0015](0015-experimental-evidence-framework.md) | Experimental Evidence Framework and the Common Evidence Contract (core, providers, templates, contracts, fixtures; GCP first reference, multicloud adoption later) | **accepted** (A-16.1, 2026-12-13); offline only |
| [0016] (not on `main`) | DuckDB extensions packaged in the pipeline image; preserved, unintegrated, on `a24a-full-preserved` (cited by doc 43 and the release plan A24A-EXT row) | proposed (A-24a); reserved number |
| [0017](0017-hapi-9-remediation-candidate.md) | HAPI FHIR Server: HAPI 9 line as remediation candidate (no migration, baseline change, build, scan or execution) | accepted as candidate selection only (A-25 phase 1.1); SIGN.R and SIGN.3 before any use |
| [0018](0018-duckdb-rebuilt-package-candidate.md) | DuckDB: rebuilt 1.5.6 package with the pinned extensions compiled in (alternative D) | accepted as candidate only |
| [0019](0019-environment-approval-replaces-d6.md) | Candidate execution approved through GitHub environments bound to the exact image (B2); replaces D6; hardware key kept as a future modality, no fallback | accepted conditionally on operational validation (doc 57 §4), D5 limited to the experiment |
| [0020](0020-evidence-for-version-matches.md) | Evidence for a vulnerability matched only by version (rule B): false positive, code absent, proven correction; no risk acceptance | **accepted in concept, not in force** (D9); **implementation suspended** by the owner on 2026-12-30 (doc 104 §6); rule A applies |
| [0021](0021-protection-of-lakehouse-objects.md) | Lakehouse objects: least right to delete, and recoverable objects | **accepted as direction**, conditional on compatibility and costs before S-01B; no operational effect |
