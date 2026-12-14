# eq0501run5: 0.5-01 offline functional-equivalence harness, local run

_Common Evidence Contract pdr.cec/1.0; collection mode: live._

## 1. Executive summary

- Experiment eq0501run5 — 0.5-01 offline functional-equivalence harness, local run (rehearsal, authorization <redacted>).
- Classification: local offline comparison; global verdict inconclusive (blocked and not executed cases kept); no cloud [partial].
- Provider: local, region unavailable (not applicable; local run, no cloud region).
- Application payer-data-readiness-gcp 0.5-01 at 21966cc89f5e; upstream v3.10.0 (659ffa0de138ac3d9293a1387317a6646c96acaa).
- Test outcomes: not run 21, partial 1, passed 12.
- Cleanup: observed; financial reconciliation: not_applicable.

## 2. Experiment configuration

_No data in the evidence._

### Dataset

_No data in the evidence._

## 3. Resource inventory

_No data in the evidence._

_Not drawn (no evidence for that variant): Planned conceptual architecture; Architecture defined in infrastructure as code; Architecture effectively provisioned; Architecture observed after cleanup._

## 4. Operational timeline

| checkpoint | status | started | ended | duration | source | errors | limitations |
|---|---|---|---|---|---|---|---|
| preflight | observed |  |  | unavailable (not recorded) | baseline pin verified against upstream.lock and the read-only copy |  |  |
| functional_tests | partial |  |  | unavailable (not recorded) | measured cases only |  | blocked and not executed cases did not run |
| cleanup | observed |  |  | unavailable (not recorded) | run-labelled containers and run directories removed |  |  |
| financial_reconciliation | not_applicable |  |  | unavailable (not recorded) | no cloud resource |  | local run; no cost incurred |

## 5. Performance metrics

_No data in the evidence._

## 6. Functional validation

| id | title | outcome | status | duration | finding |
|---|---|---|---|---|---|
| A-CODE-TREE | candidate image carries the pinned upstream tree unchanged | passed | validated_offline | unavailable (not recorded) | equivalent (dimension A; EQUIVALENT (locally)) |
| A-DEPENDENCY-PINS | pinned Python dependencies identical on both sides | passed | validated_offline | unavailable (not recorded) | equivalent (dimension A; EQUIVALENT (locally)) |
| C-REF-INTEGRITY | FHIR reference integrity fixtures and publication gate | passed | validated_offline | unavailable (not recorded) | equivalent (dimension C; EQUIVALENT (locally)) |
| C-REF-AUDIT | FHIR reference audit tests | passed | validated_offline | unavailable (not recorded) | equivalent (dimension C; EQUIVALENT (locally)) |
| C-REF-REGRESSION | FHIR reference regression tests | passed | validated_offline | unavailable (not recorded) | equivalent (dimension C; EQUIVALENT (locally)) |
| C-REF-HISTORY | FHIR reference history tests | passed | validated_offline | unavailable (not recorded) | equivalent (dimension C; EQUIVALENT (locally)) |
| C-FHIR-SCALE-TEST | FHIR scale tooling unit tests | passed | validated_offline | unavailable (not recorded) | equivalent (dimension C; EQUIVALENT (locally)) |
| C-EVIDENCE-SELFTEST | evidence package self-test | passed | validated_offline | unavailable (not recorded) | equivalent (dimension C; EQUIVALENT (locally)) |
| C-VALIDATE-SELFTEST | validator code-system classification self-test | passed | validated_offline | unavailable (not recorded) | equivalent (dimension C; EQUIVALENT (locally)) |
| C-NAMES-SELFTEST | public-names scenario self-test | passed | validated_offline | unavailable (not recorded) | equivalent (dimension C; EQUIVALENT (locally)) |
| D-QARCHIVE-SELFTEST | quality-history archive self-test (append-only, idempotent writers) | partial | partial | unavailable (not recorded) | inconclusive (dimension D; NOT SHOWN EQUIVALENT); precondition not met in the candidate environment: `git` is not in the runtime image (by design); not run there, so no comparison and no divergence |
| C-SOF-CONFORMANCE | SQL on FHIR v2 official suite against the DuckDB compiler | passed | validated_offline | unavailable (not recorded) | equivalent (dimension C; EQUIVALENT (locally)) |
| A-SYN-RETRO | Synthea record multisets: pipeline-image layout vs generator image (retrospective, 2026-12-11) | passed | validated_offline | unavailable (not recorded) | equivalent (dimension A; EQUIVALENT (locally)) |
| INV-CASE-01 | PostgreSQL / wal2json: legacy OLTP source with logical decoding (wal2json) and a replication slot | not_run | pending | unavailable (not recorded) | blocked (dimension A; PENDING VALIDATION (blocked)); gate: S-02B / G-14 (Cloud SQL) |
| INV-CASE-02 | CDC: snapshot then incremental sync from the slot into bronze (ingestion/cdc_legacy.py sync) | not_run | not_collected | unavailable (not recorded) | not_executed (dimension A; PENDING VALIDATION); planned for the 0.5-02 local matrix run (needs a local Postgres campaign); not run in 0.5-01 |
| INV-CASE-03 | DuckDB / DuckLake: lakehouse (bronze/silver/gold) on DuckDB 1.5.6 with the DuckLake extension | not_run | not_collected | unavailable (not recorded) | not_executed (dimension A; PENDING VALIDATION); needs the full pipeline inputs (Synthea output is generator-gated); 0.5-02 |
| INV-CASE-04 | dbt: dbt build: staging/marts models and 13 singular data tests (dbt/tests) | not_run | not_collected | unavailable (not recorded) | not_executed (dimension C; PENDING VALIDATION); needs bronze inputs; 0.5-02 |
| INV-CASE-05 | Identity resolution (Splink): Splink 5.0.0 identity matching, dedup quality tests, review queue | not_run | not_collected | unavailable (not recorded) | not_executed (dimension A; PENDING VALIDATION); needs silver inputs; 0.5-02 |
| INV-CASE-06 | Synthea: synthetic FHIR generation (Synthea v4.0.0, seed 42, clinician seed 42, population 500) | not_run | pending | unavailable (not recorded) | blocked (dimension A; PENDING VALIDATION (blocked)); gate: generator image block (A-09 §6.4; deployment gate not authorized) |
| INV-CASE-07 | HAPI FHIR server: two HAPI FHIR servers behind the gateways; publication of gold resources | not_run | pending | unavailable (not recorded) | blocked (dimension B; PENDING VALIDATION (blocked)); gate: HAPI block (derived image not approved; HAPI deployment blocked) |
| INV-CASE-09 | SQL on FHIR views parity: dbt fhir_views vs ViewDefinition parity (assert_fhir_view_parity) | not_run | not_collected | unavailable (not recorded) | not_executed (dimension C; PENDING VALIDATION); 0.5-02 |
| INV-CASE-10 | CARIN Blue Button: CARIN BB 2.1.0 profiles: validation (Java + tx.fhir.org) and API searches | not_run | pending | unavailable (not recorded) | blocked (dimension B; PENDING VALIDATION (blocked)); gate: HAPI block; external terminology service (network) out of offline scope |
| INV-CASE-11 | PDex: Da Vinci PDex 2.1.0 (prior authorizations, provider access data) | not_run | pending | unavailable (not recorded) | blocked (dimension B; PENDING VALIDATION (blocked)); gate: HAPI block |
| INV-CASE-12 | Provider Access: Provider Access API: attribution lists, opt-outs, claims without financial data (CARIN Basis) | not_run | pending | unavailable (not recorded) | blocked (dimension C; PENDING VALIDATION (blocked)); gate: HAPI block |
| INV-CASE-13 | Payer-to-Payer: $bulk-member-match request/response (PDex 2.1.0) | not_run | pending | unavailable (not recorded) | blocked (dimension C; PENDING VALIDATION (blocked)); gate: HAPI block |
| INV-CASE-14 | CRD / DTR / PAS: prior authorization exchange (Da Vinci CRD, DTR, PAS 2.1.0) through the gateway | not_run | pending | unavailable (not recorded) | blocked (dimension C; PENDING VALIDATION (blocked)); gate: HAPI block |
| INV-CASE-15 | SMART on FHIR: SMART backend services: discovery, signed JWT client assertions, scopes, compartments | not_run | pending | unavailable (not recorded) | blocked (dimension F; PENDING VALIDATION (blocked)); gate: HAPI block (the security check needs both FHIR servers) |
| INV-CASE-16 | Security (platform): IAM, keyless identities, guardrails | not_run | not_applicable | unavailable (not recorded) | not_applicable (dimension F; NOT APPLICABLE); no upstream counterpart; a GCP control is never presented as equivalent to an upstream behaviour |
| INV-CASE-19 | Incremental processing: incremental dbt build parity with a full rebuild (assert_cdc_current_state_matches_full), change batch repeatability | not_run | not_collected | unavailable (not recorded) | not_executed (dimension D; PENDING VALIDATION); 0.5-02 |
| INV-CASE-20 | Deduplication: identity dedup quality (assert_identity_dedupe_quality) and duplicate checks | not_run | not_collected | unavailable (not recorded) | not_executed (dimension A; PENDING VALIDATION); 0.5-02 |
| INV-CASE-21 | Recovery: replication slot WAL cap, alerts and recovery (slot drill) | not_run | pending | unavailable (not recorded) | blocked (dimension D; PENDING VALIDATION (blocked)); gate: S-02B / PG-WAL-01 (authenticated) |
| INV-CASE-28 | Performance: step durations and memory (scale benchmark; C1 local benchmark) | not_run | not_collected | unavailable (not recorded) | not_executed (dimension E; PENDING VALIDATION); dimension E records values only; no GCP measurement authorized |
| INV-CASE-29 | X12 278: X12 278 transactions | not_run | not_applicable | unavailable (not recorded) | not_applicable (dimension C; NOT APPLICABLE); not implemented upstream; X12 codes inside FHIR are not an X12 278 implementation |
| INV-CASE-30 | Orchestration (Airflow): local Airflow DAGs over the same steps | not_run | pending | unavailable (not recorded) | blocked (dimension D; PENDING VALIDATION (blocked)); gate: C1 (not authorized) |

![tests](chart-tests.svg)

## 7. Security findings

_No data in the evidence._

## 8. Failure and recovery

_No data in the evidence._

## 9. Cost analysis

Reconciliation: not_applicable. Next reading: none: no cloud resource.

| kind | service | value | currency | period | exchange rate | source |
|---|---|---|---|---|---|---|
| billed_gross |  | unavailable (not applicable; no cloud call and no cloud resource; local machine only) | USD |  |  |  |

![costs](chart-costs.svg)

## 10. Cleanup verification

| field | value |
|---|---|
| status | observed |
| verified by | docker ps -a by the run label; run directories removed |
| started | 2026-12-14T00:08:05Z |
| finished | 2026-12-14T00:08:05Z |
| residual: containers_left | 0 count [observed] |

## 11. Limitations

- local run on one developer machine; not a GCP run and no evidence of GCP behaviour
- only upstream checks that run offline without Postgres, HAPI, Java or network were measured; the rest is blocked or not executed
- the reference interpreter is a local Python 3.12 venv with upstream's pinned requirements, not upstream's CI runner
- Python patch versions differ between sides (recorded in versions); upstream pins only 3.12
- the Synthea case is retrospective (2026-12-11) and compares two GCP image layouts, not an upstream host run
- equivalence of the measured dimensions does not imply equivalence of other dimensions or of the whole system

## 12. Evidence manifest

Generator tools.equivalence 0.1.0. Every file of this report, with its SHA-256, role and origin, is listed in MANIFEST.json next to it. A hash proves integrity, not that a measurement is true.

| source | role | sha256 |
|---|---|---|
| tools/equivalence/run.py | original | abd241df4f5bd8cb933f9a8af9dc665792a9ab437622b112f5df2d28e67ea8ed |
| upstream.lock | original | a6b41ca6e03944415f326fe10b058844194e210f393483e15968664ae98308f6 |

Transformations:

- equivalence run record -> CEC tests (states mapped by tools/equivalence/states.py)
