# S-01: DuckDB/DuckLake on Cloud Storage with short-lived tokens

_Common Evidence Contract pdr.cec/1.0; collection mode: retrospective._

## 1. Executive summary

> This report is retrospective: it was produced from preserved evidence after the experiment, not by automated collection during the original run.

- Experiment S-01 — DuckDB/DuckLake on Cloud Storage with short-lived tokens (spike, authorization A-09).
- Classification: concluded; per-case consolidated results in doc 28 §9.2; findings on orphan multipart uploads, GCS bulk delete and HTTP debug logging [observed].
- Provider: gcp, region us-central1 [observed].
- Application matheusjo83/payer-data-readiness-gcp v0.3.0 at 8f7a94e; upstream v3.10.0 (659ffa0de138ac3d9293a1387317a6646c96acaa).
- Test outcomes: failed 3, not measured 2, observed 4, passed 25.
- Cleanup: observed; financial reconciliation: pending.

## 2. Experiment configuration

| key | value |
|---|---|
| token.lifetime | 300 s [observed] |
| client | DuckDB 1.5.6 (local) [observed] |

### Dataset

| key | value |
|---|---|
| generator | synthetic rows (doc 28 §3) |
| synthetic | True |

## 3. Resource inventory

| id | category | native type | layer | provisioned | after cleanup |
|---|---|---|---|---|---|
| campaign-project | project_or_account | cloudresourcemanager.Project | campaign | True [observed] | False [observed]; DELETE_REQUESTED, billing disabled; not final deletion |
| spike-bucket | object_store | storage.Bucket | persistence | True [observed] | unavailable (not collected; not in the after-cleanup inventory) |
| service-account-1 | identity | iam.ServiceAccount | identity_security | True [observed] | unavailable (not collected; not in the after-cleanup inventory) |
| service-account-2 | identity | iam.ServiceAccount | identity_security | True [observed] | unavailable (not collected; not in the after-cleanup inventory) |
| service-account-3 | identity | iam.ServiceAccount | identity_security | True [observed] | unavailable (not collected; not in the after-cleanup inventory) |
| custom-role-1 | access_policy | iam.Role | identity_security | True [observed] | unavailable (not collected; not in the after-cleanup inventory) |
| custom-role-2 | access_policy | iam.Role | identity_security | True [observed] | unavailable (not collected; not in the after-cleanup inventory) |

![inventory](chart-inventory.svg)

![Architecture effectively provisioned](diagram-provisioned.svg)

![Architecture observed after cleanup](diagram-after_cleanup.svg)

_Not drawn (no evidence for that variant): Planned conceptual architecture; Architecture defined in infrastructure as code._

## 4. Operational timeline

| checkpoint | status | started | ended | duration | source | errors | limitations |
|---|---|---|---|---|---|---|---|
| preflight | observed | 2026-12-11T21:54:13Z | 2026-12-11T21:54:13Z | 0 s [observed] | preflight.json |  | 10/10 checks ok |
| provisioning | observed | 2026-12-11T21:54:28Z | 2026-12-11T21:56:34Z | 126 s [observed] | doc 28 §9.1 (derived) |  | times from the owner-reviewed results document; 17 commands, all rc 0 |
| post_provision_inventory | observed | 2026-12-11T21:56:40Z | 2026-12-11T21:56:40Z | 0 s [observed] | inventory-after-provision.json |  |  |
| functional_tests | partial | 2026-12-11T21:58:20Z | 2026-12-11T22:40:03Z | 2,503.0 s [observed] | cases-215820.json, cases-215820-supplement.json, doc 28 §9.1 |  | main-run evidence was reconstructed from the console log after the program stopped in case 22 (truncated observations); two earlier attempts stopped before any case (IAM propagation, DuckDB setting) |
| cleanup | observed | 2026-12-11T22:40:46Z | 2026-12-11T22:41:45Z | 59 s [observed] | doc 28 §9.1 (derived) |  | no cleanup log preserved in the evidence folder; times from the results document |
| post_cleanup_audit | observed | 2026-12-11T22:42:45Z | 2026-12-11T22:42:45Z | 0 s [observed] | inventory-after-cleanup.json |  | project DELETE_REQUESTED (not final deletion), billing disabled |
| financial_reconciliation | pending |  |  | unavailable (not recorded) | cost/ledger.json |  | definitive billing pending |
| lease_acquisition | not_collected |  |  | unavailable (not recorded) | retrospective builder |  | no separate record for this checkpoint in the S-01 evidence |
| effective_configuration | not_collected |  |  | unavailable (not recorded) | retrospective builder |  | no separate record for this checkpoint in the S-01 evidence |
| execution_start | not_collected |  |  | unavailable (not recorded) | retrospective builder |  | no separate record for this checkpoint in the S-01 evidence |
| execution_sampling | not_collected |  |  | unavailable (not recorded) | retrospective builder |  | no separate record for this checkpoint in the S-01 evidence |
| failure_recovery_tests | not_collected |  |  | unavailable (not recorded) | retrospective builder |  | no separate record for this checkpoint in the S-01 evidence |
| evidence_export_before_cleanup | not_collected |  |  | unavailable (not recorded) | retrospective builder |  | no separate record for this checkpoint in the S-01 evidence |

![timeline](chart-timeline.svg)

![durations](chart-durations.svg)

## 5. Performance metrics

| name | unit | status | aggregation | interval_s | samples | summary | source | context |
|---|---|---|---|---|---|---|---|---|
| token.http_status_vs_expiry | count | observed | sample |  | 24 | see samples | cases-215820-supplement.json expiry_probes | 1 = request accepted (HTTP 200), 0 = refused; t is seconds relative to the token's exp (tokeninfo) |
| token.accepted_after_expiry | s | observed | max |  | 0 | 20.6 s [observed] | expiry_probes | one token, one run; acceptance after expiry is not documented and varies |
| token.first_refusal_after_expiry | s | observed | min |  | 0 | 25.9 s [observed] | expiry_probes |  |

![metric-token-http_status_vs_expiry](chart-metric-token-http_status_vs_expiry.svg)

![summary-s](chart-summary-s.svg)

## 6. Functional validation

| id | title | outcome | status | duration | finding |
|---|---|---|---|---|---|
| main-1 | main run case 1 | passed | observed | unavailable (not recorded) |  |
| main-2 | main run case 2 | passed | observed | unavailable (not recorded) |  |
| main-3 | main run case 3 | passed | observed | unavailable (not recorded) |  |
| main-4 | main run case 4 | passed | observed | unavailable (not recorded) |  |
| main-5 | main run case 5 | passed | observed | unavailable (not recorded) |  |
| main-16a | main run case 16a | passed | observed | unavailable (not recorded) |  |
| main-15 | main run case 15 | passed | observed | unavailable (not recorded) |  |
| main-6 | main run case 6 | not_measured | not_collected | unavailable (not recorded) | recorded classification: not provoked |
| main-19 | main run case 19 | observed | observed | unavailable (not recorded) | recorded classification: recorded |
| main-20 | main run case 20 | failed | failed | unavailable (not recorded) | recorded classification: fail |
| main-9 | main run case 9 | passed | observed | unavailable (not recorded) |  |
| main-10 | main run case 10 | passed | observed | unavailable (not recorded) |  |
| main-7 | main run case 7 | passed | observed | unavailable (not recorded) |  |
| main-8 | main run case 8 | passed | observed | unavailable (not recorded) |  |
| main-14 | main run case 14 | passed | observed | unavailable (not recorded) |  |
| main-12 | main run case 12 | passed | observed | unavailable (not recorded) |  |
| main-17 | main run case 17 | passed | observed | unavailable (not recorded) |  |
| main-18 | main run case 18 | observed | observed | unavailable (not recorded) | recorded classification: recorded |
| main-16 | main run case 16 | not_measured | not_collected | unavailable (not recorded) | recorded classification: not provoked |
| main-11 | main run case 11 | passed | observed | unavailable (not recorded) |  |
| main-13 | main run case 13 | passed | observed | unavailable (not recorded) |  |
| supplement-16 | interrupted multipart upload (writer process killed after 35 s) | passed | observed | unavailable (not recorded) |  |
| supplement-17b | orphan multipart identification | passed | observed | unavailable (not recorded) |  |
| supplement-18b | safe removal of incomplete uploads | passed | observed | unavailable (not recorded) |  |
| supplement-18c | safe removal of DuckLake orphan files | passed | observed | unavailable (not recorded) |  |
| supplement-E | exact acceptance of an expired token by Cloud Storage | observed | observed | unavailable (not recorded) | recorded classification: recorded |
| supplement-6 | expiry during a read (statement starts 30 s before exp; no cache) | passed | observed | unavailable (not recorded) |  |
| supplement-19 | cache-served read after rejection | observed | observed | unavailable (not recorded) | recorded classification: recorded |
| supplement-20 | read that must reach Cloud Storage after rejection | passed | observed | unavailable (not recorded) |  |
| supplement-9b | renewal after rejection, same connection | passed | observed | unavailable (not recorded) |  |
| supplement-11 | recovery through a new connection | failed | failed | unavailable (not recorded) | recorded classification: fail |
| supplement-13 | integrity of the persisted objects | failed | failed | unavailable (not recorded) | recorded classification: fail |
| supplement-22 | negative permissions and invalid credentials | passed | observed | unavailable (not recorded) |  |
| supplement-21 | no credential in logs or outputs | passed | observed | unavailable (not recorded) | recorded classification: pass (outputs) / finding (HTTP debug log) |

![tests](chart-tests.svg)

## 7. Security findings

| kind | id or key | detail |
|---|---|---|
| control | user_managed_keys | 0 count [observed] |
| finding | S01-F21 | unknown [observed] DuckDB 1.5.6 HTTP logging writes the Authorization header in clear; logs were summarized without tokens and deleted; HTTP logging must stay off |
| finding | S01-F17 | unknown [observed] DuckDB multipart uploads failed statements leave incomplete multipart uploads; abort by prefix and lifecycle backstop |
| finding | S01-F18 | unknown [observed] ducklake_delete_orphaned_files on GCS bulk-delete POST refused (HTTP 400); per-object deletion used |
| finding | S01-F22 | unknown [observed] impersonated access tokens the revoke endpoint returned 400; tokens stay valid until expiry |

## 8. Failure and recovery

| id | description | status | recovery | recovery time |
|---|---|---|---|---|
| S01-A1 | stopped before any case: impersonation refused (IAM_PERMISSION_DENIED, iam.serviceAccounts.getAccessToken) about 1 min after the token-creator grant: propagation | observed | runner fixed offline and the run restarted | unavailable (not recorded) |
| S01-A2 | phase A steps missing: DuckDB 1.5.6 rejects the deprecated setting http_logging_output (client fixed to enable_logging('HTTP')); then reader impersonation not yet propagated | observed | runner fixed offline and the run restarted | unavailable (not recorded) |

## 9. Cost analysis

Reconciliation: pending. Next reading: not before 2026-12-15T23:13Z (72 h) and after the December 2026 billing period closes. owner, 2026-12-12: provisional reconciliation accepted as sufficient for the S-02 financial gate only; the definitive cost stays pending Definitive cost pending; never recorded as zero.

| kind | service | value | currency | period | exchange rate | source |
|---|---|---|---|---|---|---|
| authorized_envelope |  | 0.5 USD [observed]; an authorization, not spending | USD |  |  | cost/ledger.json |
| estimate |  | 0.05 USD [estimated]; nominal; estimate (gross list prices, doc 28 §4) | USD |  |  | cost/ledger.json |
| estimate |  | 0.1 USD [estimated]; failure_case; estimate (gross list prices, doc 28 §4) | USD |  |  | cost/ledger.json |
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
| verified by | inventory-after-cleanup.json: DELETE_REQUESTED, billing disabled |
| started | 2026-12-11T22:40:46Z |
| finished | 2026-12-11T22:41:45Z |
| residual: project.delete_requested | True [observed]; recoverable for about 30 days; not restored |
| residual: multipart.incomplete_uploads_aborted | 48 count [observed]; aborted in cleanup |

## 11. Limitations

- retrospective: rebuilt in A-14 from preserved evidence; not collected by the framework during the original run
- finding severities are unknown: the original evidence assigns none, and the builder does not invent one
- main-run cases were reconstructed from the console log (observations truncated to 200 characters)
- the consolidated per-case result is in doc 28 §9.2; this document lists each run's recorded outcome
- the after-cleanup inventory lists the project only; inner resources are not_collected there
- no resource metrics were collected
- definitive cost pending

## 12. Evidence manifest

Generator eef.providers.gcp.retro 1.0.1. Every file of this report, with its SHA-256, role and origin, is listed in MANIFEST.json next to it. A hash proves integrity, not that a measurement is true.

| source | role | sha256 |
|---|---|---|
| docs/evidence/v0.3.0/s01/cases-215820-supplement.json | original | ca2cf25c02de0180076332082b13c05737e6141f9e65da6f349a0a11bd9adaaa |
| docs/evidence/v0.3.0/s01/cases-215820.json | original | e42b30d7905cf4e2b244cdc671c1a95a02ab6fe92470ca04b3f0d5d53c73387e |
| docs/evidence/v0.3.0/s01/client-results-cases-215820-supplement.json | original | 411e020dfd155b475b335c33bb8e32d433297cef1e8faeb88a32e5db9a103d48 |
| docs/evidence/v0.3.0/s01/http-log-summary.json | original | 17a79cf7dde5116899d33c1219c0394d3130e9877b742d7760ccb6140e02e3e6 |
| docs/evidence/v0.3.0/s01/inventory-after-cleanup.json | original | 3233397d98240b012a51f946d918221ef69271d81f54aa04d178fdf0b0fb3f8e |
| docs/evidence/v0.3.0/s01/inventory-after-provision.json | original | 8c2ca2531068ee7f8ebb8bdb22f53b49547e8422a0651c973cad6f21d482614a |
| docs/evidence/v0.3.0/s01/inventory-before-cleanup.json | original | 55c34435b0b9ea5fbb52cafe7cdbc8c175da6ad5c7cad5fcb25777e059cbef11 |
| docs/evidence/v0.3.0/s01/preflight.json | original | 1ada5af981734e510f1fe6451c343d432e51efe5a82487dc66951628d44c857d |
| docs/28-s01-authenticated.md | derived | ea62ed936534513ea021a3dc6af0c1c57a979ebf2aa9ff0a5f01ff1190ca0186 |

Transformations:

- read the preserved S-01 files
- timeline points absent from the files taken from doc 28 §9.1 (derived source)
- main run and supplement listed separately; no consolidation, no reclassification
- costs from cost/ledger.json through eef.core.finance
