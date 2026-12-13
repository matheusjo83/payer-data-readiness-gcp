# G-08: Lease spike: Firestore and Cloud Storage conditional writes

_Common Evidence Contract pdr.cec/1.0; collection mode: retrospective._

## 1. Executive summary

> This report is retrospective: it was produced from preserved evidence after the experiment, not by automated collection during the original run.

- Experiment G-08 — Lease spike: Firestore and Cloud Storage conditional writes (spike, authorization A-08).
- Classification: concluded: 32 cases passed, 1 passed failing closed, 2 recorded; cleanup verified [observed].
- Provider: gcp, region us-central1 [observed].
- Application matheusjo83/payer-data-readiness-gcp v0.3.0 at 8f7a94e; upstream v3.10.0 (659ffa0de138ac3d9293a1387317a6646c96acaa).
- Test outcomes: observed 2, passed 35.
- Cleanup: observed; financial reconciliation: pending.

## 2. Experiment configuration

| key | value |
|---|---|
| apis.enabled | 9 count [observed] |
| firestore.concurrency_mode | PESSIMISTIC [observed] |
| bucket.public_access_prevention | enforced [observed] |
| limits.planned_max_active | 7200 s [observed] |
| limits.used_fraction | 0.154 ratio [observed] |

### Dataset

| key | value |
|---|---|
| generator | synthetic lease documents |
| synthetic | True |

## 3. Resource inventory

| id | category | native type | layer | provisioned | after cleanup |
|---|---|---|---|---|---|
| campaign-project | project_or_account | cloudresourcemanager.Project | campaign | True [observed] | False [observed]; DELETE_REQUESTED, billing disabled; not final deletion |
| lease-firestore | document_store | firestore.Database | persistence | True [observed] | False [observed] |
| lease-bucket | object_store | storage.Bucket | persistence | True [observed] | False [observed]; bucket 404 after cleanup |
| service-account-1 | identity | iam.ServiceAccount | identity_security | True [observed] | False [observed] |
| service-account-2 | identity | iam.ServiceAccount | identity_security | True [observed] | False [observed] |
| custom-role-1 | access_policy | iam.Role | identity_security | True [observed] | False [observed] |
| custom-role-2 | access_policy | iam.Role | identity_security | True [observed] | False [observed] |
| custom-role-3 | access_policy | iam.Role | identity_security | True [observed] | False [observed] |
| custom-role-4 | access_policy | iam.Role | identity_security | True [observed] | False [observed] |
| custom-role-5 | access_policy | iam.Role | identity_security | True [observed] | False [observed] |
| custom-role-6 | access_policy | iam.Role | identity_security | True [observed] | False [observed] |
| spike-budget | budget | billingbudgets.Budget | lifecycle | True [observed] | False [observed] |

![inventory](chart-inventory.svg)

![Architecture effectively provisioned](diagram-provisioned.svg)

![Architecture observed after cleanup](diagram-after_cleanup.svg)

_Not drawn (no evidence for that variant): Planned conceptual architecture; Architecture defined in infrastructure as code._

## 4. Operational timeline

| checkpoint | status | started | ended | duration | source | errors | limitations |
|---|---|---|---|---|---|---|---|
| preflight | observed | 2026-12-11T20:21:32Z | 2026-12-11T20:21:32Z | 0 s [observed] | preflight.json |  | 7/7 checks ok |
| provisioning | observed | 2026-12-11T20:21:52Z | 2026-12-11T20:25:33Z | 221 s [observed] | timeline.json |  | three configuration failures were fixed during provisioning (see failures) |
| post_provision_inventory | observed | 2026-12-11T20:25:55Z | 2026-12-11T20:25:55Z | 0 s [observed] | inventory-after-provision.json |  |  |
| lease_acquisition | not_applicable |  |  | unavailable (not recorded) | retrospective builder |  | the lease protocol was the subject of the spike (cases); no campaign lease was held |
| functional_tests | observed | 2026-12-11T20:26:45Z | 2026-12-11T20:37:48Z | 663 s [observed] | cases-202645.json, cases-202715.json |  |  |
| evidence_export_before_cleanup | observed | 2026-12-11T20:38:29Z | 2026-12-11T20:38:29Z | 0 s [observed] | timeline.json (audit_read) |  | audit logs read before cleanup; summarized in audit-summary.json |
| cleanup | observed | 2026-12-11T20:39:14Z | 2026-12-11T20:40:29Z | 75 s [observed] | timeline.json, cleanup.log |  |  |
| post_cleanup_audit | observed | 2026-12-11T20:41:09Z | 2026-12-11T20:41:09Z | 0 s [observed] | inventory-after-cleanup.json |  | project DELETE_REQUESTED (not final deletion), billing disabled, bucket 404 |
| financial_reconciliation | pending |  |  | unavailable (not recorded) | cost/ledger.json |  | definitive billing pending |
| effective_configuration | not_collected |  |  | unavailable (not recorded) | retrospective builder |  | no separate record for this checkpoint in the G-08 evidence |
| execution_start | not_collected |  |  | unavailable (not recorded) | retrospective builder |  | no separate record for this checkpoint in the G-08 evidence |
| execution_sampling | not_collected |  |  | unavailable (not recorded) | retrospective builder |  | no separate record for this checkpoint in the G-08 evidence |
| failure_recovery_tests | not_collected |  |  | unavailable (not recorded) | retrospective builder |  | no separate record for this checkpoint in the G-08 evidence |

![timeline](chart-timeline.svg)

![durations](chart-durations.svg)

## 5. Performance metrics

| name | unit | status | aggregation | interval_s | samples | summary | source | context |
|---|---|---|---|---|---|---|---|---|
| lease.firestore.conditional_write_latency | ms | observed | p50 |  | 0 | 1,276.8 ms [observed] | cases-202715.json latency | 95 conditional writes from one client in us-central1 to a temporary project |
| lease.firestore.conditional_write_latency | ms | observed | p95 |  | 0 | 1,382.5 ms [observed] | cases-202715.json latency | 95 conditional writes from one client in us-central1 to a temporary project |
| lease.firestore.conditional_write_latency | ms | observed | max |  | 0 | 1,503.9 ms [observed] | cases-202715.json latency | 95 conditional writes from one client in us-central1 to a temporary project |
| lease.firestore.conditional_writes | count | observed | sum |  | 0 | 95 count [observed] | cases-202715.json latency |  |
| lease.gcs.conditional_write_latency | ms | observed | p50 |  | 0 | 512.4 ms [observed] | cases-202715.json latency | 94 conditional writes from one client in us-central1 to a temporary project |
| lease.gcs.conditional_write_latency | ms | observed | p95 |  | 0 | 1,300.0 ms [observed] | cases-202715.json latency | 94 conditional writes from one client in us-central1 to a temporary project |
| lease.gcs.conditional_write_latency | ms | observed | max |  | 0 | 1,458.2 ms [observed] | cases-202715.json latency | 94 conditional writes from one client in us-central1 to a temporary project |
| lease.gcs.conditional_writes | count | observed | sum |  | 0 | 94 count [observed] | cases-202715.json latency |  |
| api.requests | count | observed | sum |  | 0 | 597 count [observed] | cases-202715.json requests |  |
| lifecycle.provisioning | s | observed | last |  | 0 | 221 s [observed] | timeline.json durations_s |  |
| lifecycle.provisioning_incl_budget | s | observed | last |  | 0 | 239 s [observed] | timeline.json durations_s |  |
| lifecycle.cases_battery | s | observed | last |  | 0 | 633 s [observed] | timeline.json durations_s |  |
| lifecycle.cleanup | s | observed | last |  | 0 | 75 s [observed] | timeline.json durations_s |  |
| lifecycle.resources_active_project_create_to_delete_request | s | observed | last |  | 0 | 1108 s [observed] | timeline.json durations_s |  |
| cpu.utilization | percent | not_collected |  |  | 0 | unavailable (not collected) | retrospective builder | serverless stores; no resource metrics were collected |
| memory.utilization | percent | not_collected |  |  | 0 | unavailable (not collected) | retrospective builder | serverless stores; no resource metrics were collected |
| network.bytes | bytes | not_collected |  |  | 0 | unavailable (not collected) | retrospective builder | serverless stores; no resource metrics were collected |

![summary-ms](chart-summary-ms.svg)

![summary-s](chart-summary-s.svg)

## 6. Functional validation

| id | title | outcome | status | duration | finding |
|---|---|---|---|---|---|
| smoke-1-gcs | unchanged protocol through the real API: acquire, renew, intent, release, acquisition after release, adopt | passed | observed | 10.12 s [observed] |  |
| smoke-1-firestore | unchanged protocol through the real API: acquire, renew, intent, release, acquisition after release, adopt | passed | observed | 12.83 s [observed] |  |
| 1-gcs | unchanged protocol through the real API: acquire, renew, intent, release, acquisition after release, adopt | passed | observed | 17.16 s [observed] |  |
| 2-gcs | 8 concurrent acquirers of one deployment | passed | observed | 7.53 s [observed] |  |
| 3-gcs | stale precondition refused, status code recorded | passed | observed | 5.58 s [observed] |  |
| 4-gcs | lease holder deletes the live lease | passed | observed | 5.23 s [observed] |  |
| 1-gcs | unchanged protocol through the real API: acquire, renew, intent, release, acquisition after release, adopt | passed | observed | 8.8 s [observed] |  |
| 2-gcs | 8 concurrent acquirers of one deployment | passed | observed | 6.99 s [observed] |  |
| 3-gcs | stale precondition refused, status code recorded | passed | observed | 4.34 s [observed] |  |
| 4-gcs | lease holder deletes the live lease | passed | observed | 6.72 s [observed] |  |
| 1-gcs | unchanged protocol through the real API: acquire, renew, intent, release, acquisition after release, adopt | passed | observed | 7.57 s [observed] |  |
| 2-gcs | 8 concurrent acquirers of one deployment | passed | observed | 7.19 s [observed] |  |
| 3-gcs | stale precondition refused, status code recorded | passed | observed | 5.82 s [observed] |  |
| 4-gcs | lease holder deletes the live lease | passed | observed | 8.04 s [observed] |  |
| 1-firestore | unchanged protocol through the real API: acquire, renew, intent, release, acquisition after release, adopt | passed | observed | 12 s [observed] |  |
| 2-firestore | 8 concurrent acquirers of one deployment | passed | observed | 6.5 s [observed] |  |
| 3-firestore | stale precondition refused, status code recorded | passed | observed | 5.78 s [observed] |  |
| 4-firestore | lease holder deletes the live lease | passed | observed | 7.3 s [observed] |  |
| 1-firestore | unchanged protocol through the real API: acquire, renew, intent, release, acquisition after release, adopt | passed | observed | 11.72 s [observed] |  |
| 2-firestore | 8 concurrent acquirers of one deployment | passed | observed | 7.2 s [observed] |  |
| 3-firestore | stale precondition refused, status code recorded | passed | observed | 8.12 s [observed] |  |
| 4-firestore | lease holder deletes the live lease | passed | observed | 7.7 s [observed] |  |
| 1-firestore | unchanged protocol through the real API: acquire, renew, intent, release, acquisition after release, adopt | passed | observed | 11.53 s [observed] |  |
| 2-firestore | 8 concurrent acquirers of one deployment | passed | observed | 6.37 s [observed] |  |
| 3-firestore | stale precondition refused, status code recorded | passed | observed | 8.26 s [observed] |  |
| 4-firestore | lease holder deletes the live lease | passed | observed | 6.18 s [observed] |  |
| 5-gcs | holder deletes the live object and every noncurrent version (purge) | passed | observed | 14.46 s [observed] | recorded classification: pass (fail closed) |
| 6-gcs | holder lists and reads soft-deleted versions | observed | observed | 6.59 s [observed] | recorded classification: recorded |
| 7-gcs | write-back of an old lease state (restore) | passed | observed | 13.09 s [observed] |  |
| 7-firestore | write-back of an old lease state (restore) | passed | observed | 10.95 s [observed] |  |
| 8-both | holder tries to change soft delete, lifecycle, IAM, delete protection | passed | observed | 9.69 s [observed] |  |
| 9-both | holder outside its prefix / database | passed | observed | 6.86 s [observed] |  |
| 3b-firestore | transaction commit after a concurrent update | observed | observed | 3.46 s [observed] | recorded classification: recorded |
| 1b-gcs | expiry, takeover with runtime proof, old process resumes; ambiguous responses | passed | observed | 94.95 s [observed] |  |
| 12-gcs | genesis marker: holder cannot delete or overwrite it; recreation after a full loss refused | passed | observed | 93.4 s [observed] |  |
| 1b-firestore | expiry, takeover with runtime proof, old process resumes; ambiguous responses | passed | observed | 91.86 s [observed] |  |
| 12-firestore | genesis marker: holder cannot delete or overwrite it; recreation after a full loss refused | passed | observed | 97.58 s [observed] |  |

![tests](chart-tests.svg)

## 7. Security findings

| kind | id or key | detail |
|---|---|---|
| control | user_managed_keys | 0 count [observed] |
| control | custom_roles | 6 count [observed] |
| control | audit.permission_denied_calls | 18 count [observed]; denials expected by the negative cases |

## 8. Failure and recovery

| id | description | status | recovery | recovery time |
|---|---|---|---|---|
| G08-P1 | unconditional bucket binding needs --condition=None when the policy has conditions (fixed, resumed) | observed | fixed and resumed | unavailable (not recorded) |
| G08-P2 | audit config: firestore.googleapis.com refused; Firestore audit logs are datastore.googleapis.com (fixed) | observed | fixed and resumed | unavailable (not recorded) |
| G08-P3 | budget in USD refused: the billing account currency is BRL; created as BRL 12.00 | observed | fixed and resumed | unavailable (not recorded) |

## 9. Cost analysis

Reconciliation: pending. Next reading: not before 2026-12-15T23:13Z (72 h) and after the December 2026 billing period closes. owner, 2026-12-12: provisional reconciliation accepted as sufficient for the S-02 financial gate only; the definitive cost stays pending Definitive cost pending; never recorded as zero.

| kind | service | value | currency | period | exchange rate | source |
|---|---|---|---|---|---|---|
| authorized_envelope |  | 1.67 USD [observed]; an authorization, not spending | USD |  |  | cost/ledger.json |
| estimate |  | 0.65 USD [estimated]; nominal; estimate, 30 % contingency | USD |  |  | cost/ledger.json |
| estimate |  | 1.17 USD [estimated]; failure_case; estimate, 30 % contingency | USD |  |  | cost/ledger.json |
| provisional_observation |  | 0 BRL [observed]; provisional reading 2026-12-12T23:13:00Z: R$ 0.00 and no detailed charge for either experiment; credits and discounts not identified; no service rows; not a definitive cost | BRL | 2026-12-10 to 2026-12-12 | 0.2 USD per BRL (hypothesis; hypothesis [H]: 5.0 BRL/USD, the rate used for the spike budgets; no conversion applies to an observation of no charge, 2026-12-12) | Cloud Billing Reports, read manually by the owner in the console (no export, no API, no infrastructure) |
| billed_gross |  | unavailable (pending; definitive billing not reconciled) | USD |  |  | cost/ledger.json |
| credits |  | unavailable (pending; definitive billing not reconciled) | USD |  |  | cost/ledger.json |
| discounts |  | unavailable (pending; definitive billing not reconciled) | USD |  |  | cost/ledger.json |
| net |  | unavailable (pending; definitive billing not reconciled) | USD |  |  | cost/ledger.json |

![costs](chart-costs.svg)

## 10. Cleanup verification

| field | value |
|---|---|
| status | observed |
| verified by | inventory-after-cleanup.json: DELETE_REQUESTED, billing disabled, bucket 404 |
| started | 2026-12-11T20:39:14Z |
| finished | 2026-12-11T20:40:29Z |
| residual: project.delete_requested | True [observed]; recoverable for about 30 days; not restored |

## 11. Limitations

- retrospective: rebuilt in A-14 from preserved evidence; not collected by the framework during the original run
- per-request latencies are summarized (p50/p95/max) as recorded; raw requests stay in requests-*.jsonl
- no CPU, memory or network metrics: serverless stores and no Monitoring collection
- after-cleanup inventory lists the project only; deletion of inner resources comes from cleanup.log and timeline.json
- definitive cost pending

## 12. Evidence manifest

Generator eef.providers.gcp.retro 1.0.1. Every file of this report, with its SHA-256, role and origin, is listed in MANIFEST.json next to it. A hash proves integrity, not that a measurement is true.

| source | role | sha256 |
|---|---|---|
| docs/evidence/v0.3.0/g08/SANITIZATION.json | derived | 529ea33b211818d714308d3f6c6ba7b95fa73143f482c2b744df062d752a1f9e |
| docs/evidence/v0.3.0/g08/audit-summary.json | original | 5829f4e1e91408b8254e7bddb33e06dd049aa79936d73dca0aa2156ea6066a31 |
| docs/evidence/v0.3.0/g08/cases-202645.json | original | 7269162f41fae120a3b7a8758900125f701dbb8790fb3de0afd18005018038f7 |
| docs/evidence/v0.3.0/g08/cases-202715.json | original | 472e653f7968f8227d62faf7a6b3c68296bb6ded03755e128ea33f328c97335e |
| docs/evidence/v0.3.0/g08/cleanup.log | derived | a8d53003703959932d481dfe4ca81100a3e503a7e612c671c9f103931ba94700 |
| docs/evidence/v0.3.0/g08/deadline-watcher.log | original | b8429149107123fa2d30b4b3a6dc827f6b7d6f7c1b1bbed99dddc6700f79023a |
| docs/evidence/v0.3.0/g08/gcloud-journal.jsonl | derived | 6ca657219d5777087baf6c2646451da3540ca8e3089d00a6fae3dab6a7d25b5f |
| docs/evidence/v0.3.0/g08/iam-snapshot.json | derived | ba2da50b8ca27901031130f485368edbbfffd21eef106668d42e3a033f38d346 |
| docs/evidence/v0.3.0/g08/inventory-after-cleanup.json | original | ece26e1d4bf7687b5c56a0ddcf80caa91b83141769e9c16c1d94689fc8bd6472 |
| docs/evidence/v0.3.0/g08/inventory-after-provision.json | original | a798085716ce58ea0a0488e86e3c044f85741285c290d29ef084b898a786651e |
| docs/evidence/v0.3.0/g08/inventory-before-cleanup.json | original | e85c87ed458ea69acdb28f9dee99dead07bf8be8bd263375e245abe552438258 |
| docs/evidence/v0.3.0/g08/preflight.json | original | 71398f6a255a3ca47cbdc25b8309ec4f1e643aa127fb370a71f2f031bd3b2a8b |
| docs/evidence/v0.3.0/g08/requests-202645.jsonl | original | dc09addf810243ce12002e5ea24be78084aac12e56e00b66c9d72acf0400a980 |
| docs/evidence/v0.3.0/g08/requests-202715.jsonl | original | a60f7676d967857d673a113c9f6c86721915c866c949e12153cf750b94735349 |
| docs/evidence/v0.3.0/g08/timeline.json | original | 79a63c47e2858cca42fdeeab202672deafd8869e7cdcef116d69c6aefeeaf312 |

Transformations:

- read the preserved G-08 files
- mapped timeline, cases, latency, inventories, IAM snapshot and audit summary to pdr.cec/1.0
- costs from cost/ledger.json through eef.core.finance
- no value changed; no case reclassified
- EEF-17 (A-19): read the redacted copies of the files listed in SANITIZATION.json (identifiers and caller IP replaced by placeholders); no measured field changed; originals stay in Git history at the recorded commit
