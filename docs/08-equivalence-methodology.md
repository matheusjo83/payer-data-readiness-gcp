# 08. Functional equivalence methodology and preliminary matrix

Status: revised 2026-12-11 for the approval brief §6. Every row is **PENDING VALIDATION**: no
adapted or GCP run exists. Equivalence is never declared without a demonstration.

Update 2026-12-14 (A-22): the local-level harness that implements this method is doc 41
(`tools/equivalence/`). Its first local run compared offline upstream checks between the pinned
reference and the GCP runtime image ("equivalent locally" for those checks only, dimensions A and C);
the rows below are unchanged and stay PENDING VALIDATION until 0.5-02 fills them. Doc 41 §4 maps the
harness states to the classes here.

Update 2026-12-14 (A-23, 0.5-02): the 30-row local matrix is doc 42 (`tools/equivalence/matrix_spec.json`,
evidence `docs/evidence/equivalence-0.5-02/`). Two independent local rounds compared upstream v3.10.0
and the GCP runtime image on the PostgreSQL/CDC and lakehouse/dbt pipeline (same seeds, dataset,
`--as-of` and change batch) plus the doc 41 checks with the same Python patch on both sides. Result
by row: 8 **EQUIVALENT (locally)**, 18 PENDING VALIDATION (blocked: HAPI, generator, Cloud SQL, GCS,
Cloud Run, C1), 1 NOT SHOWN EQUIVALENT (INV-22), 1 PENDING VALIDATION (not executed, INV-28), 2 NOT
APPLICABLE (INV-16, INV-29 X12). No measured case diverged. Global verdict: **NOT SHOWN EQUIVALENT**.
The table in §4 keeps its upstream-capability view; doc 42 §5 is the row-level status. Local results
prove nothing about Cloud SQL, Cloud Storage or Cloud Run.

## 1. Rules

- Reference: upstream at the pinned tag v3.10.0 `659ffa0` (doc 02), run with upstream's own
  harness on a GitHub-hosted runner, **and** an upstream repeat control, because upstream outputs
  vary between runs (AWS found unexplained report differences with matching input fingerprints [I]).
- Same baseline, datasets, seeds (42 calibration; others for evaluation), volumes, scenarios,
  component versions, acceptance criteria, functional tests and metric collection method, wherever
  technically possible; every exception is listed with its reason.
- Same Synthea settings, change-batch seed and clock, code-system snapshots by SHA-256, dataset
  fingerprints (`fingerprint.json`). Two runs used the same data only if fingerprints match.
- Compared outputs: dbt test results; gold tables by `EXCEPT ALL` both ways; canonical FHIR outputs;
  quality snapshot metrics except time, memory and CPU; HL7 validation summaries; API check counts.
- **Classes** (brief §6):
  - **EQUIVALENT** — the fixed criterion was met, within the upstream repeat-control spread;
  - **NOT EQUIVALENT** — the criterion was run and failed; the difference is kept;
  - **NOT SHOWN EQUIVALENT** — the run happened but the evidence cannot decide (spread too wide,
    adapter changes the observable, partial coverage); a demonstrated subset may be named;
  - **NOT APPLICABLE** — nothing to port, with the reason;
  - **PENDING VALIDATION** — not run yet. A check that did not run is never counted as passing.
- Criteria are fixed before the run and never relaxed afterwards; negative results are kept.
- Levels of evidence: local adapted run (emulators/containers) ≠ GCP run. A local EQUIVALENT is
  reported as "equivalent locally" until a GCP run confirms it.
- The G-A control (Compose on a Compute Engine VM, 1x) separates the effect of the platform
  services from the effect of the code: G-B vs upstream, G-A vs upstream, G-B vs G-A.

## 2. Dimensions (judged separately; one never implies another)

| Dimension | Question | Evidence |
|---|---|---|
| Functional | Do the same checks pass with the same outcomes? | upstream checks and their counts |
| Data | Are the produced data identical? | fingerprints, `EXCEPT ALL`, canonical FHIR outputs |
| Interoperability | Do the FHIR APIs and profiles behave the same for a client? | API checks, HL7 validator summaries, Inferno kits where used |
| Operational | Do lifecycle, failure and recovery behave the same? | failure checks, recovery times, cleanup results |
| Security | Are authorization behaviours (SMART, keys, revocation) and platform controls the same? | `fhir-security-check`; doc 07 controls (platform security is reported as a difference, not as equivalence) |

**Differences that are recorded, not classified:** architectural differences (Cloud Run vs
Compose, Cloud SQL vs containers, Workflows vs Airflow) and performance differences (latency,
throughput, cold start, scaling). Performance is reported as measured values with conditions
(doc 14 §Performance), never as "equivalent".

## 3. X12 and FHIR codes

Upstream implements **no X12 transaction** (no X12 278). X12 review action codes (A1/A3/A4)
appear only as codes inside PAS/PDex FHIR resources; their presence is **not** an X12
implementation. The X12 row stays **NOT APPLICABLE**.

## 4. Preliminary matrix (upstream v3.10.0 capabilities, confirmed by inspection)

Column "Dim." names the dimensions each row is judged on (F functional, D data, I interoperability,
O operational, S security). Every row is **PENDING VALIDATION**: no adapted or GCP run exists.

| Area | Dim. | Upstream capability [I] | Method | GCP concern | Status |
|---|---|---|---|---|
| Legacy source + CDC | F D O | Postgres 16 + wal2json, slot cap, peek/advance | `cdc-check`, slot metrics, EXCEPT ALL vs Postgres | wal2json on Cloud SQL [D supported]; version and options [P] | PENDING VALIDATION |
| Slot drill | F O | `pg_switch_wal()` + `CHECKPOINT` as superuser | alert, loss, recovery | No SUPERUSER on Cloud SQL [D]; adapter like AWS's non-superuser drill [I] | PENDING VALIDATION |
| Bronze ingestion | F D | NDJSON, PBM files, code systems | load log, row counts, fingerprints | inputs pre-staged in GCS | PENDING VALIDATION |
| DuckLake lakehouse | F D O | Postgres catalog + Parquet, concurrent writers, commit retries | rebuild vs incremental, EXCEPT ALL | data path on GCS (S1–S3, doc 03 §4.3) | PENDING VALIDATION |
| dbt silver/gold + tests | F D | ~70+ models, data tests, warnings by design | dbt run results identical | none expected | PENDING VALIDATION |
| SQL on FHIR v2 | F I | 133/133 shareable tests | `conformance` | none | PENDING VALIDATION |
| Identity resolution | F D | Splink + deterministic baseline, review seed | precision/recall vs ground truth, gates unchanged | memory at scale | PENDING VALIDATION |
| FHIR profile validation | F I | CARIN BB 2.1.0, PDex 2.1.0, CRD/DTR/PAS 2.1.0; tx.fhir.org | `fhir-validate-all`, error/warning counts | live dependency on tx.fhir.org (record server version) | PENDING VALIDATION |
| Patient Access API (HAPI) | F I | search, Bulk `$export`, 143 checks | `fhir-api-check` | HAPI on Cloud SQL; cold start | PENDING VALIDATION |
| Provider Access, Payer-to-Payer | F I | PDex `$davinci-data-export`, `$bulk-member-match`, HRex `$member-match`, opt-outs, consent, export expiry | `fhir-provider-api-check` | sidecar topology | PENDING VALIDATION |
| SMART authorization | F I S | App Launch (PKCE), Backend Services (JWT), persistent keys, revocation, introspection | `fhir-security-check` | keys in Secret Manager | PENDING VALIDATION |
| Prior authorization | F I | CRD, DTR, PAS 2.1.0 payer side, Subscriptions with outbox | `fhir-prior-auth-check` | notification endpoints inside the instance | PENDING VALIDATION |
| FHIR referential integrity (v3.10.0) | F D I | reference contract, preflight gate, independent audit | `fhir-reference-audit` | — | PENDING VALIDATION |
| Failure behaviour | F O | `fhir-failure-check`: DB down, HAPI down, gateway killed during export | 12 checks, each classified | stopping one sidecar or Cloud SQL needs an adapter; some checks may end NOT SHOWN EQUIVALENT | PENDING VALIDATION |
| API performance | perf. | k6 five scenarios | p50/p95/p99, throughput, errors — compared only as "within/outside upstream spread" | k6 image CVE (AWS D-65) | PENDING VALIDATION |
| Data quality history | F D | snapshots, history, dashboard | `dq-check` | history stays in GitHub (as AWS) | PENDING VALIDATION |
| Scale 10×/30× | perf. | pipeline benchmark, HAPI on PostgreSQL | upstream metrics + platform facts | cost; memory limit 32 GiB per task | PENDING VALIDATION (not in C1) |
| Orchestration | F O | Airflow DAGs | same steps, retries, exclusion | Workflows replaces Airflow | PENDING VALIDATION; outputs compared, not the scheduler |
| **X12** | — | **Not implemented upstream**: only X12 review action codes (A1/A3/A4) inside PAS/PDex resources, counted as unverified; "no X12 278" [I] | — | — | **NOT APPLICABLE** (no X12 component exists to port) |
| Cloud Healthcare API | — | not used upstream | — | — | NOT APPLICABLE |

### 4.1 Offline evidence added in v0.3.0 (A-07 §13) — **no status above changes**

Every row stays PENDING VALIDATION: nothing has run on GCP. The table only records which local
or simulated evidence now exists, by class.

| Row | Evidence | Class |
|---|---|---|
| Legacy source + CDC; Slot drill | non-superuser slot create/peek/advance/drop; allowlist refusal; slot lost past a 48 MB cap and reads refused; recovery; restart; delegation granted and revoked (doc 19 S-02) | local test (PostgreSQL 16.16 container), not Cloud SQL |
| Bronze, DuckLake, dbt, Patient/Provider Access APIs | upstream C1 steps run unchanged through `pdr-step` and the docker shim, 3 timed local runs (doc 06 §C1 local benchmark) | local test; the step outcomes are upstream's own checks on this machine |
| Failure behaviour | the 12 checks classified: 5 portable, 4 need a Cloud SQL stop/start adapter, 3 not reproducible in the one-service topology (doc 19 S-03) | inspection |
| Orchestration | Workflows definition: intent ids, reconciliation, no automatic re-run on ambiguity (doc 10 §2.1) | simulation (harness, 19 tests) |

### 4.2 Evidence added by A-09: **no status above changes**

| Row | Evidence | Class |
|---|---|---|
| Synthetic data (Synthea) | Synthea moved to an isolated `generator` image. Same records in all 24 NDJSON files before and after the split; record order varies between runs of the same image, so byte equality is not the criterion (doc 27 §5) | local measurement |
| DuckLake on object storage | 22 S-01 cases against **real Cloud Storage**, with DuckDB local and a local catalog. Write, read, commit, renewal and exact retry pass. Failed statements leave incomplete multipart uploads, and the DuckLake orphan function fails on GCS (doc 28 §9) | class A spike (real service, synthetic data); catalog on Cloud SQL not covered |
| Failure behaviour | Cloud SQL adapter post-condition (offline); A vs B comparison (doc 29 §2); checks 6–9 **partial**, 10–12 **none** in the one-service topology | simulation / inspection |
| Images | runtime and generator images with SBOM, scan, policy and gate (doc 27) | local build |

The matrix rows stay PENDING VALIDATION. S-01 is a spike, not an equivalence run of the upstream
pipeline.

## 5. AWS cross-reference

AWS records ci-matched x86_64 at its v0.7.0 tag as **NOT SHOWN EQUIVALENT** (backlog 0.8-09) [I].
Each platform is evaluated against upstream individually; a GCP result is never inferred from an
AWS result, and cross-cloud comparisons use the same upstream pin.
