# EQ-0.5-02: 0.5-02 local functional-equivalence matrix (PostgreSQL/CDC, lakehouse/dbt)

_Common Evidence Contract pdr.cec/1.0; collection mode: live._

## 1. Executive summary

- Experiment EQ-0.5-02 — 0.5-02 local functional-equivalence matrix (PostgreSQL/CDC, lakehouse/dbt) (rehearsal, authorization <redacted>).
- Classification: local offline matrix; global verdict inconclusive over 30 rows; no cloud [partial].
- Provider: local, region unavailable (not applicable; local run, no cloud region).
- Application payer-data-readiness-gcp 0.5-02 at e1231dc1cfdb; upstream v3.10.0 (659ffa0de138ac3d9293a1387317a6646c96acaa).
- Test outcomes: not run 21, partial 1, passed 8.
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
| preflight | observed |  |  | unavailable (not recorded) | reference environment verified (clone, suite, image, lock, extensions) |  |  |
| functional_tests | partial |  |  | unavailable (not recorded) | two independent local rounds |  | blocked rows did not run |
| cleanup | observed |  |  | unavailable (not recorded) | run-labelled containers, anonymous volumes and networks removed; inventories before and after |  |  |
| financial_reconciliation | not_applicable |  |  | unavailable (not recorded) | no cloud resource |  | local run; no cost incurred |

## 5. Performance metrics

_No data in the evidence._

## 6. Functional validation

| id | title | outcome | status | duration | finding |
|---|---|---|---|---|---|
| INV-01 | PostgreSQL / wal2json: legacy OLTP source with logical decoding (wal2json) and a replication slot | not_run | pending | unavailable (not recorded) | blocked (PENDING VALIDATION (blocked)); subresults: local=equivalent; cloud=blocked |
| INV-02 | CDC: snapshot then incremental sync from the slot into bronze (ingestion/cdc_legacy.py sync) | not_run | pending | unavailable (not recorded) | blocked (PENDING VALIDATION (blocked)); subresults: local=equivalent; cloud=blocked |
| INV-03 | DuckDB / DuckLake: lakehouse (bronze/silver/gold) on DuckDB 1.5.6 with the DuckLake extension | not_run | pending | unavailable (not recorded) | blocked (PENDING VALIDATION (blocked)); subresults: local=equivalent; cloud=blocked |
| INV-04 | dbt: dbt build: staging/marts models and 13 singular data tests (dbt/tests) | not_run | pending | unavailable (not recorded) | blocked (PENDING VALIDATION (blocked)); subresults: local=equivalent; local-fhir-terminology=blocked; cloud=blocked |
| INV-05 | Identity resolution (Splink): Splink 5.0.0 identity matching, dedup quality tests, review queue | not_run | pending | unavailable (not recorded) | blocked (PENDING VALIDATION (blocked)); subresults: local=equivalent; cloud=blocked |
| INV-06 | Synthea: synthetic FHIR generation (Synthea v4.0.0, seed 42, clinician seed 42, population 500) | not_run | pending | unavailable (not recorded) | blocked (PENDING VALIDATION (blocked)); subresults: generation (A)=blocked; pre-generated dataset (B)=blocked; retrospective=equivalent |
| INV-07 | HAPI FHIR server: two HAPI FHIR servers behind the gateways; publication of gold resources | not_run | pending | unavailable (not recorded) | blocked (PENDING VALIDATION (blocked)); subresults: local=equivalent; publication=blocked |
| INV-08 | SQL on FHIR: ViewDefinition compiler to DuckDB (fhir/sof_duckdb) and the official SQL on FHIR v2 suite | passed | validated_offline | unavailable (not recorded) | equivalent (EQUIVALENT (locally)); subresults: local=equivalent; cloud=not_applicable |
| INV-09 | SQL on FHIR views parity: dbt fhir_views vs ViewDefinition parity (assert_fhir_view_parity) | not_run | pending | unavailable (not recorded) | blocked (PENDING VALIDATION (blocked)); subresults: local=equivalent; parity test=blocked |
| INV-10 | CARIN Blue Button: CARIN BB 2.1.0 profiles: validation (Java + tx.fhir.org) and API searches | not_run | pending | unavailable (not recorded) | blocked (PENDING VALIDATION (blocked)); subresults: local=blocked; cloud=blocked |
| INV-11 | PDex: Da Vinci PDex 2.1.0 (prior authorizations, provider access data) | not_run | pending | unavailable (not recorded) | blocked (PENDING VALIDATION (blocked)); subresults: local=blocked; cloud=blocked |
| INV-12 | Provider Access: Provider Access API: attribution lists, opt-outs, claims without financial data (CARIN Basis) | not_run | pending | unavailable (not recorded) | blocked (PENDING VALIDATION (blocked)); subresults: local=equivalent; api=blocked |
| INV-13 | Payer-to-Payer: $bulk-member-match request/response (PDex 2.1.0) | not_run | pending | unavailable (not recorded) | blocked (PENDING VALIDATION (blocked)); subresults: local=blocked; cloud=blocked |
| INV-14 | CRD / DTR / PAS: prior authorization exchange (Da Vinci CRD, DTR, PAS 2.1.0) through the gateway | not_run | pending | unavailable (not recorded) | blocked (PENDING VALIDATION (blocked)); subresults: local=blocked; cloud=blocked |
| INV-15 | SMART on FHIR: SMART backend services: discovery, signed JWT client assertions, scopes, compartments | not_run | pending | unavailable (not recorded) | blocked (PENDING VALIDATION (blocked)); subresults: local=blocked; cloud=blocked |
| INV-16 | Security (platform): IAM, keyless identities, guardrails | not_run | not_applicable | unavailable (not recorded) | not_applicable (NOT APPLICABLE); subresults: platform=not_applicable |
| INV-17 | FHIR structural validation (offline part): how validate.py classifies unknown codes of code systems the server does not have (self-test, no validator run) | passed | validated_offline | unavailable (not recorded) | equivalent (EQUIVALENT (locally)); subresults: local=equivalent; cloud=not_applicable |
| INV-18 | FHIR reference integrity: offline reference integrity fixtures and publication gate; audit; regression; history | passed | validated_offline | unavailable (not recorded) | equivalent (EQUIVALENT (locally)); subresults: local=equivalent; cloud=not_applicable |
| INV-19 | Incremental processing: incremental dbt build parity with a full rebuild (assert_cdc_current_state_matches_full), change batch repeatability | not_run | pending | unavailable (not recorded) | blocked (PENDING VALIDATION (blocked)); subresults: local=equivalent; cloud=blocked |
| INV-20 | Deduplication: identity dedup quality (assert_identity_dedupe_quality) and duplicate checks | not_run | pending | unavailable (not recorded) | blocked (PENDING VALIDATION (blocked)); subresults: local=equivalent; cloud=blocked |
| INV-21 | Recovery: replication slot WAL cap, alerts and recovery (slot drill) | not_run | pending | unavailable (not recorded) | blocked (PENDING VALIDATION (blocked)); subresults: local=not_executed; cloud=blocked |
| INV-22 | Idempotence: upstream: quality-history archive is append-only and idempotent; GCP: pdr-step claims (one execution per intent) | partial | partial | unavailable (not recorded) | inconclusive (NOT SHOWN EQUIVALENT); subresults: local=inconclusive; gcp-claims=not_applicable |
| INV-23 | Evidence packages: upstream evidence package format and self-test (checksums, provenance, secrets in logs) | passed | validated_offline | unavailable (not recorded) | equivalent (EQUIVALENT (locally)); subresults: local=equivalent; cloud=not_applicable |
| INV-24 | Public names scenario: public-names tables generators and nickname seed (item 8.5) | passed | validated_offline | unavailable (not recorded) | equivalent (EQUIVALENT (locally)); subresults: local=equivalent; cloud=not_applicable |
| INV-25 | FHIR scale tooling: fhir_scale unit tests | passed | validated_offline | unavailable (not recorded) | equivalent (EQUIVALENT (locally)); subresults: local=equivalent; cloud=not_applicable |
| INV-26 | Code identity: the candidate image carries the pinned upstream tree unchanged | passed | validated_offline | unavailable (not recorded) | equivalent (EQUIVALENT (locally)); subresults: local=equivalent; cloud=not_applicable |
| INV-27 | Dependencies: pinned Python dependencies (requirements.txt) on both sides | passed | validated_offline | unavailable (not recorded) | equivalent (EQUIVALENT (locally)); subresults: local=equivalent; cloud=not_applicable |
| INV-28 | Performance: step durations and memory (scale benchmark; C1 local benchmark) | not_run | not_collected | unavailable (not recorded) | not_executed (PENDING VALIDATION); subresults: local=not_executed |
| INV-29 | X12 278: X12 278 transactions | not_run | not_applicable | unavailable (not recorded) | not_applicable (NOT APPLICABLE); subresults: all=not_applicable |
| INV-30 | Orchestration (Airflow): local Airflow DAGs over the same steps | not_run | pending | unavailable (not recorded) | blocked (PENDING VALIDATION (blocked)); subresults: cloud=blocked |

![tests](chart-tests.svg)

## 7. Security findings

_No data in the evidence._

## 8. Failure and recovery

_No data in the evidence._

## 9. Cost analysis

Reconciliation: not_applicable. Next reading: none: no cloud resource.

| kind | service | value | currency | period | exchange rate | source |
|---|---|---|---|---|---|---|
| billed_gross |  | unavailable (not applicable; no cloud call and no cloud resource) | USD |  |  |  |

![costs](chart-costs.svg)

## 10. Cleanup verification

| field | value |
|---|---|
| status | observed |
| verified by | docker ps -a / network ls by the run label, inventories before and after |
| started | 2026-12-14T00:52:09Z |
| finished | 2026-12-14T00:52:09Z |
| residual: resources_left | 0 count [observed] |

## 11. Limitations

- local runs on one developer machine; no GCP behaviour is shown
- a row is equivalent only if all its subresults are; blocked cloud subresults keep their rows blocked
- measured rounds: 2; harness cases re-run with the reference image (Python 3.12.16) and a host venv control (3.12.15)

## 12. Evidence manifest

Generator tools.equivalence.matrix 0.2.0. Every file of this report, with its SHA-256, role and origin, is listed in MANIFEST.json next to it. A hash proves integrity, not that a measurement is true.

| source | role | sha256 |
|---|---|---|
| tools/equivalence/matrix.py | original | 9ea63fa52d54ea0d20fa2c71340e7cdfd32035514db917b7517986a4e3a144a8 |
| tools/equivalence/matrix_spec.json | original | b4bff45e1d87f87d8e9d556daa8f4294baeb447e2dfc9b0e739227048d43e39a |
| upstream.lock | original | a6b41ca6e03944415f326fe10b058844194e210f393483e15968664ae98308f6 |

Transformations:

- campaign extracts -> table comparisons -> cases -> matrix rows (tools/equivalence/matrix.py)
