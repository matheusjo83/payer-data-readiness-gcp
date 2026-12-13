# S-02: Cloud SQL PostgreSQL 16 logical decoding (wal2json) spike

_Common Evidence Contract pdr.cec/1.0; collection mode: retrospective._

## 1. Executive summary

> This report is retrospective: it was produced from preserved evidence after the experiment, not by automated collection during the original run.

- Experiment S-02 — Cloud SQL PostgreSQL 16 logical decoding (wal2json) spike (spike, authorization A-11).
- Classification: operationally concluded, with partial technical validation (owner, A-12): 7 passed, 3 observed, 1 failed (C03), 2 not measured (C12 revocation time, C13) [partial].
- Provider: gcp, region us-central1 [observed].
- Application matheusjo83/payer-data-readiness-gcp v0.4.0 at 024d9ee; upstream v3.10.0 (659ffa0de138ac3d9293a1387317a6646c96acaa).
- Test outcomes: failed 1, not measured 2, observed 3, passed 7.
- Cleanup: observed; financial reconciliation: pending.

## 2. Experiment configuration

| key | value |
|---|---|
| window | 7200 s [observed] |
| cleanup_start_deadline | 4800 s [observed] |
| emergency_end_deadline | 9000 s [observed] |

### Dataset

| key | value |
|---|---|
| generator | upstream legacy_db/seed/generate_legacy_data.py (unchanged) |
| cdc.changes | 200 count [observed] |
| c08.duration | 200.4 s [observed] |
| synthetic | True |

## 3. Resource inventory

| id | category | native type | layer | provisioned | after cleanup |
|---|---|---|---|---|---|
| campaign-project | project_or_account | cloudresourcemanager.Project | campaign | True [observed] | False [observed]; DELETE_REQUESTED, billing disabled; not final deletion |
| pdr-s02-pg | database | sqladmin.Instance | persistence | True [observed] | False [observed] |
| service-account-1 | identity | iam.ServiceAccount | identity_security | True [observed] | False [observed] |
| service-account-2 | identity | iam.ServiceAccount | identity_security | True [observed] | False [observed] |
| spike-budget | budget | billingbudgets.Budget | lifecycle | True [observed] | False [observed] |

![inventory](chart-inventory.svg)

![Architecture effectively provisioned](diagram-provisioned.svg)

![Architecture observed after cleanup](diagram-after_cleanup.svg)

_Not drawn (no evidence for that variant): Planned conceptual architecture; Architecture defined in infrastructure as code._

## 4. Operational timeline

| checkpoint | status | started | ended | duration | source | errors | limitations |
|---|---|---|---|---|---|---|---|
| preflight | observed | 2026-12-12T23:19:10Z | 2026-12-12T23:19:10Z | 0 s [observed] | preflight.json |  | 13/13 checks ok |
| provisioning | observed | 2026-12-12T23:19:23Z | 2026-12-12T23:27:11Z | 468 s [observed] | timeline.json |  | budget creation failed once (USER_PROJECT_DENIED, propagation) and succeeded on retry (doc 33 §8.7) |
| post_provision_inventory | observed | 2026-12-12T23:27:28Z | 2026-12-12T23:27:28Z | 0 s [observed] | inventory-provisioned.json |  |  |
| effective_configuration | observed | 2026-12-12T23:27:28Z | 2026-12-12T23:27:28Z | 0 s [observed] | instance-settings.json, instance-describe-before-cleanup.json |  | settings read once; no change history |
| execution_sampling | partial |  |  | unavailable (not recorded) | cases.json C10 samples |  | only the C10 retained-WAL samples exist; no CPU, memory, storage, I/O or network metrics (Monitoring API not enabled) |
| functional_tests | partial | 2026-12-12T23:30:08Z | 2026-12-12T23:50:55Z | 1,247.0 s [observed] | cases.json |  | C03 failed; C12 revocation time and C13 not measured; not repeated (a new provisioning is an owner decision) |
| failure_recovery_tests | observed | 2026-12-12T23:30:25Z | 2026-12-12T23:50:48Z | 1,223.0 s [observed] | cases.json C07, C09, C11 |  |  |
| evidence_export_before_cleanup | partial |  |  | unavailable (not recorded) | instance-describe-before-cleanup.json, cases.json |  | instance description and cases kept; audit events not collected (Logging API not enabled) |
| cleanup | observed | 2026-12-12T23:51:16Z | 2026-12-12T23:53:16Z | 120 s [observed] | timeline.json, cleanup.log, cleanup-intents.jsonl |  | backup listing after instance deletion returned 403 (rc 1); no backups were configured |
| post_cleanup_audit | observed | 2026-12-12T23:54:11Z | 2026-12-12T23:54:11Z | 0 s [observed] | inventory-after-cleanup.json, budget-confirmation.json |  | project DELETE_REQUESTED (not final deletion); budget absence confirmed manually by the owner |
| financial_reconciliation | pending |  |  | unavailable (not recorded) | cost/ledger.json |  | billing for S-02 not yet read |
| lease_acquisition | not_collected |  |  | unavailable (not recorded) | retrospective builder |  | no separate record for this checkpoint in the S-02 evidence |
| execution_start | not_collected |  |  | unavailable (not recorded) | retrospective builder |  | no separate record for this checkpoint in the S-02 evidence |

![timeline](chart-timeline.svg)

![durations](chart-durations.svg)

## 5. Performance metrics

| name | unit | status | aggregation | interval_s | samples | summary | source | context |
|---|---|---|---|---|---|---|---|---|
| wal.retained | bytes | observed | sample |  | 21 | see samples | cases.json C10 (pg_replication_slots) | one unconsumed logical slot under the case's bounded write loop on db-custom-1-3840, 10 GiB SSD; wal_status reserved throughout |
| wal.retained_growth | GiB/h | observed | rate |  | 0 | 4.05 GiB/h [observed] | cases.json C10 | measured for this write loop over 604 s; not a property of Cloud SQL and not upstream's workload |
| wal.retained_after_sync | bytes | observed | last |  | 0 | 25976 bytes [observed] | cases.json C10 |  |
| wal.disk_fill_time | h | hypothesis | last |  | 0 | 2-2.5 h [hypothesis]; extrapolation at the same rate on a 10 GiB disk without auto-resize; not measured | doc 33 §8.8 extrapolation |  |
| recovery.restart_operation | s | observed | last |  | 0 | 12.6 s [observed] | cases.json C09 |  |
| recovery.reachable_after_restart | s | observed | last |  | 0 | 0.9 s [observed] | cases.json C09 |  |
| recovery.stop | s | observed | last |  | 0 | 49.1 s [observed] | cases.json C11 |  |
| recovery.start | s | observed | last |  | 0 | 213.3 s [observed] | cases.json C11 |  |
| recovery.reachable_after_start | s | observed | last |  | 0 | 0.8 s [observed] | cases.json C11 |  |
| lifecycle.instance_creation | s | observed | last |  | 0 | 260 s [observed] | timeline.json |  |
| lifecycle.cleanup | s | observed | last |  | 0 | 120 s [observed] | timeline.json |  |
| lifecycle.iam_propagation | s | observed | last |  | 0 | 1.7 s [observed] | timeline.json |  |
| db.cpu.utilization | percent | not_collected |  |  | 0 | unavailable (not collected) | retrospective builder | Cloud Monitoring API not enabled in S-02 (not authorized to enable new APIs) |
| db.memory.utilization | percent | not_collected |  |  | 0 | unavailable (not collected) | retrospective builder | Cloud Monitoring API not enabled in S-02 (not authorized to enable new APIs) |
| db.disk.bytes_used | bytes | not_collected |  |  | 0 | unavailable (not collected) | retrospective builder | Cloud Monitoring API not enabled in S-02 (not authorized to enable new APIs) |
| db.disk.io_ops | count | not_collected |  |  | 0 | unavailable (not collected) | retrospective builder | Cloud Monitoring API not enabled in S-02 (not authorized to enable new APIs) |
| db.network.bytes | bytes | not_collected |  |  | 0 | unavailable (not collected) | retrospective builder | Cloud Monitoring API not enabled in S-02 (not authorized to enable new APIs) |

![metric-wal-retained](chart-metric-wal-retained.svg)

![summary-s](chart-summary-s.svg)

## 6. Functional validation

| id | title | outcome | status | duration | finding |
|---|---|---|---|---|---|
| C01 | server version and replication settings | passed | observed | 2.2 s [observed] |  |
| C02 | replication attribute, owner, upstream schema | passed | observed | 2.7 s [observed] |  |
| C03 | operations denied to identities without the right | failed | failed | 4 s [observed] | an Admin-API user could CREATE ROLE (cloudsqlsuperuser membership); the three other operations were denied (42501) |
| C04 | wal2json format-version 2: create, peek, get, advance, drop; ordering | passed | observed | 2.9 s [observed] |  |
| C05 | pg_switch_wal, CHECKPOINT, pg_checkpoint without superuser | observed | observed | 4.5 s [observed] |  |
| C06 | settable flags (max_slot_wal_keep_size and others) | observed | observed | 1 s [observed] |  |
| C07 | consumer interrupted and restarted: no loss, no duplicate | passed | observed | 3.1 s [observed] |  |
| C08 | upstream seed, snapshot, changes, sync, slot-status unchanged | passed | observed | 200.4 s [observed] |  |
| C09 | instance restart: slot and confirmed_flush_lsn kept; sync continues | passed | observed | 19.6 s [observed] |  |
| C10 | stalled slot: WAL retention under a bounded write loop | observed | observed | 726.1 s [observed] |  |
| C11 | Cloud SQL adapter (S-03 checks 6-7): stop and start with post-condition | passed | observed | 274.3 s [observed] |  |
| C13 | drop every slot, verify none left (before access is revoked) | not_measured | not_collected | 1.1 s [observed] | not verified: the case treated every database error as unreachable (raw case status: not verifiable: the instance is deleted in cleanup; classification per doc 33 §8.7); sub-step C13b (best effort): not verifiable: the instance is deleted in cleanup |
| C12 | revocation: NOREPLICATION and cloudsql.client removed | not_measured | partial | 5.4 s [observed] | partly measured: NOREPLICATION took effect; revocation time not measured (method artifact) (raw case status: passed; classification per doc 33 §8.7) |

![tests](chart-tests.svg)

## 7. Security findings

| kind | id or key | detail |
|---|---|---|
| control | user_managed_keys | 0 count [observed] |
| control | network.authorized_networks | 0 count [observed] |
| control | postgres.superuser | False [observed] |
| control | audit.events | unavailable (not collected; Cloud Logging API not enabled in S-02) |
| finding | S02-C03 | unknown [observed] Cloud SQL Admin API users Admin-API users are members of cloudsqlsuperuser (CREATEROLE, CREATEDB); upstream's CDC user should be a plain SQL role |

## 8. Failure and recovery

| id | description | status | recovery | recovery time |
|---|---|---|---|---|
| S02-P1 | gcloud sql instances create has no --labels flag | observed | labels applied through the Admin API once RUNNABLE (fixed in the run) | unavailable (not recorded) |
| S02-P2 | proxy --gcloud-auth needed the isolated gcloud on PATH | observed | PATH fixed before any case | unavailable (not recorded) |
| S02-P3 | budget creation USER_PROJECT_DENIED right after enabling the Budgets API | observed | retry about 90 s later succeeded; fail-closed order stopped provisioning before the instance | unavailable (not recorded) |
| S02-C09 | instance restart | observed | slot and confirmed_flush_lsn kept; sync rc 0 | 18.6 s [observed] |
| S02-C11 | instance stop and start | observed | reachable after start; slot kept | 213.3 s [observed] |

## 9. Cost analysis

Reconciliation: pending. Next reading: after the billing delay; with G-08/S-01 not before 2026-12-15T23:13Z and after the period closes. Definitive cost pending; never recorded as zero.

| kind | service | value | currency | period | exchange rate | source |
|---|---|---|---|---|---|---|
| authorized_envelope |  | 0.5 USD [observed]; an authorization, not spending | USD |  |  | cost/ledger.json |
| estimate |  | 0.15 USD [estimated]; nominal; estimate, gross list prices (doc 33 §8.3) | USD |  |  | cost/ledger.json |
| estimate |  | 0.25 USD [estimated]; failure_case; estimate, gross list prices (doc 33 §8.3) | USD |  |  | cost/ledger.json |
| estimate |  | 0.04 USD [estimated]; run; estimate, gross list prices (doc 33 §8.3) | USD |  |  | cost/ledger.json |
| billed_gross |  | unavailable (pending; definitive billing not reconciled) | USD |  |  | cost/ledger.json |
| credits |  | unavailable (pending; definitive billing not reconciled) | USD |  |  | cost/ledger.json |
| discounts |  | unavailable (pending; definitive billing not reconciled) | USD |  |  | cost/ledger.json |
| net |  | unavailable (pending; definitive billing not reconciled) | USD |  |  | cost/ledger.json |

![costs](chart-costs.svg)

## 10. Cleanup verification

| field | value |
|---|---|
| status | observed |
| verified by | inventory-after-cleanup.json (DELETE_REQUESTED, billing disabled); owner console check of the budget |
| started | 2026-12-12T23:51:16Z |
| finished | 2026-12-12T23:53:16Z |
| residual: project.delete_requested | True [observed]; recoverable for about 30 days; not restored |
| residual: budget.listable_after_deletion | not listable after project deletion: owner check [observed] |

## 11. Limitations

- retrospective: rebuilt in A-14 from preserved evidence; not collected by the framework during the original run
- finding severities are unknown: the original evidence assigns none, and the builder does not invent one
- Monitoring metrics and audit events were not collected (APIs not enabled; not authorized)
- 4.05 GiB/h describes the C10 write loop on that instance only; it is not a Cloud SQL property
- C12 revocation time and C13 slot removal were not measured and were not repeated
- the budget's absence after project deletion was confirmed manually in the console
- definitive cost pending

## 12. Evidence manifest

Generator eef.providers.gcp.retro 1.0.1. Every file of this report, with its SHA-256, role and origin, is listed in MANIFEST.json next to it. A hash proves integrity, not that a measurement is true.

| source | role | sha256 |
|---|---|---|
| docs/evidence/v0.4.0/s02/SANITIZATION.json | derived | 26088c610f52824d151c1043dcaf2bbf6ee7b4d98f17fa30586ab6c6e690a6ac |
| docs/evidence/v0.4.0/s02/budget-confirmation.json | original | 14b42c414c2262217495436a46d7330a624ccada25895164a9bef49d1f004ca6 |
| docs/evidence/v0.4.0/s02/cases.json | original | ef2586aa454f9df7f0bac555936d517fecead9d8a69111bc79edb0be91195fd3 |
| docs/evidence/v0.4.0/s02/cleanup-intents.jsonl | original | 0dd91957fdedcfd7c6f654f92c23cf946eace378ce5911b3c710052abaefdeb8 |
| docs/evidence/v0.4.0/s02/cleanup.log | derived | 353321b396358071fa8c3fab44bc635b8d1d422c27a072d76286c734273691ae |
| docs/evidence/v0.4.0/s02/deadline.log | original | 0d5ce209bfddb0e44966370ae406c107616d830dc43a80cb3e6030340b6977eb |
| docs/evidence/v0.4.0/s02/gcloud-journal.jsonl | derived | a376d561c2573c27b651c35bdd0a325ead68b7535cbb64f3a1ee19ed5b3cbbd6 |
| docs/evidence/v0.4.0/s02/instance-describe-before-cleanup.json | original | f2a86a2bacb3ba9bd5f21226c2577e9941100c49a3a12c344a5fcfcbcb92e6ae |
| docs/evidence/v0.4.0/s02/instance-settings.json | original | 97cf6e54b8f221710ad071c7bdf232f2e3c4794c0fded94d183aa2ab4ffacd7d |
| docs/evidence/v0.4.0/s02/inventory-after-cleanup.json | original | b67d2ba8c163b6371c844d4e1a9d9cddc3adc8b4807f3e79425cd81de07de412 |
| docs/evidence/v0.4.0/s02/inventory-provisioned.json | original | 9ae802f673596c22189c9a6b6dba8274177c0e39ad0614a8be8f7c6621ed06c0 |
| docs/evidence/v0.4.0/s02/preflight.json | original | d198df4f8017a1bdeea98a41b3edc9a94cc38184bf9a84eed12fed9ed67dfd8b |
| docs/evidence/v0.4.0/s02/timeline.json | original | fd05dacfce9174c82581596d64f2db1a7fd55dd1f5cf2b4a9e539c48cbe28ca7 |
| docs/33-a11-reviews-and-plans.md | derived | 1c93bf3c064cf75101e587f8839be23a347fdb4a8e0fc19e276e51b1f71d7bdf |

Transformations:

- read the preserved S-02 files
- case outcomes as classified by the owner in A-12 (doc 33 §8.7): C03 failed, C12 and C13 not measured; raw statuses kept in findings; C13b folded into C13
- C10 samples copied unchanged; growth rate copied; extrapolation marked hypothesis
- costs from cost/ledger.json through eef.core.finance
- EEF-17 (A-19): read the redacted copies of the files listed in SANITIZATION.json (identifiers and caller IP replaced by placeholders); no measured field changed; originals stay in Git history at the recorded commit
