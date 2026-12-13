# S-02B-SIM-CAMPAIGN: S-02B Cloud SQL least privilege, revocation, slot removal and WAL guard

_Common Evidence Contract pdr.cec/1.0; collection mode: simulated._

## 1. Executive summary

- Experiment S-02B-SIM-CAMPAIGN — S-02B Cloud SQL least privilege, revocation, slot removal and WAL guard (campaign, authorization <redacted>).
- Classification: simulated S-02B campaign through the EEF-19 collectors with injected failures (simulated) [simulated].
- Provider: gcp, region us-central1 [simulated].
- Application matheusjo83/payer-data-readiness-gcp v0.4.0 at 94ffa0b; upstream v3.10.0 (659ffa0de138ac3d9293a1387317a6646c96acaa).
- Test outcomes: observed 2, passed 3.
- Cleanup: simulated; financial reconciliation: pending.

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
| preflight | simulated | 2026-01-01T00:00:00Z | 2026-01-01T00:00:00Z | 0.569 s [simulated] | S-02B simulated campaign (A-20) |  |  |
| lease_acquisition | not_applicable |  |  | unavailable (not recorded) | S-02B run record |  | no lease in a temporary spike project |
| provisioning | simulated | 2026-01-01T00:01:00Z | 2026-01-01T00:09:00Z | 480 s [simulated] | simulated journal |  | provisioning is a journal entry in the rehearsal; no collector |
| post_provision_inventory | simulated | 2026-01-01T00:09:00Z | 2026-01-01T00:09:00Z | 0 s [simulated] | S-02B simulated campaign (A-20) |  |  |
| effective_configuration | simulated | 2026-01-01T00:09:00Z | 2026-01-01T00:09:00Z | 0 s [simulated] | S-02B simulated campaign (A-20) |  |  |
| execution_start | simulated | 2026-01-01T00:10:00Z | 2026-01-01T00:10:00Z | 0 s [simulated] | S-02B simulated campaign (A-20) |  |  |
| execution_sampling | partial | 2026-01-01T00:12:00Z | 2026-01-01T00:22:00Z | 600 s [simulated] | M06 and M08, every 30 s |  | 2 of 42 sample reads incomplete, stale or failed (recorded as unknown, never zero) |
| functional_tests | partial | 2026-01-01T00:23:00Z | 2026-01-01T00:23:00Z | 0 s [simulated] | S-02B simulated campaign (A-20) | M09 attempt 1: CollectorError: M09: nothing collected (['authorization', 'authorization', 'authorization']) | some collectors failed or were not run; this checkpoint is incomplete |
| failure_recovery_tests | not_applicable |  |  | unavailable (not recorded) | S-02B run record |  | restart cases are not in S-02B scope (measured in S-02) |
| evidence_export_before_cleanup | simulated | 2026-01-01T00:48:00Z | 2026-01-01T00:48:00Z | 0 s [simulated] | S-02B simulated campaign (A-20) |  |  |
| cleanup | partial | 2026-01-01T00:48:00Z | 2026-01-01T00:55:00Z | 420 s [simulated] | S-02B simulated campaign (A-20) |  | cleanup ran but was not verified by an inventory |
| post_cleanup_audit | simulated | 2026-01-01T00:57:00Z | 2026-01-01T00:57:00Z | 0 s [simulated] | S-02B simulated campaign (A-20) |  |  |
| financial_reconciliation | pending |  |  | unavailable (not recorded) | S-02B run record |  | definitive cost read by the owner after the billing delay |

![timeline](chart-timeline.svg)

![durations](chart-durations.svg)

## 5. Performance metrics

| name | unit | status | aggregation | interval_s | samples | summary | source | context |
|---|---|---|---|---|---|---|---|---|
| wal.retained | bytes | simulated | sample | 30 | 21 | see samples | pg_replication_slots (read-only query) | simulated: invented rate; M06 slot rows and M08 disk series through tools/s02b/wal_metrics.py |
| wal.retained_growth | GiB/h | simulated | rate |  | 0 | 7.035 GiB/h [simulated] | least-squares slope over the samples | window [720.0, 1320.0] s, this workload only |
| wal.minutes_to_cleanup_line | min | hypothesis | last |  | 0 | 42.5 min [hypothesis]; constant-rate extrapolation; not a measurement | tools/s02b/wal_guard.py estimate |  |
| db.disk.bytes_used | bytes | simulated | sample | 30 | 19 | see samples | Google API: Cloud Monitoring cloudsql.googleapis.com/database/disk/bytes_used (M08) | newest point of each read; stale or missing points are left out (unknown, never zero) |
| db.cpu.utilization | percent | not_collected |  |  | 0 | unavailable (not collected) | Google API: Cloud Monitoring (M09, optional) | collection failed (authorization); not zero, not absent |
| db.memory.utilization | percent | not_collected |  |  | 0 | unavailable (not collected) | Google API: Cloud Monitoring (M09, optional) | collection failed (authorization); not zero, not absent |
| db.postgresql.num_backends | count | not_collected |  |  | 0 | unavailable (not collected) | Google API: Cloud Monitoring (M09, optional) | collection failed (authorization); not zero, not absent |
| revocation.connector_denial | s | simulated | sample | 5.0 | 3 | see samples | fresh-proxy probes, confirmed denials | t is the repetition index; values are seconds from the role removal to a confirmed refusal |

![metric-db-disk-bytes_used](chart-metric-db-disk-bytes_used.svg)

![metric-revocation-connector_denial](chart-metric-revocation-connector_denial.svg)

![metric-wal-retained](chart-metric-wal-retained.svg)

## 6. Functional validation

| id | title | outcome | status | duration | finding |
|---|---|---|---|---|---|
| C03 | least privilege of the CDC user (variants A Admin API, B SQL CREATE ROLE, C IAM database authentication) | passed | simulated | unavailable (not recorded) | recommended variant B; A: failed; B: passed; C: passed |
| C10b | retained WAL rate under upstream's own write workload (stalled slot) | observed | simulated | unavailable (not recorded) | guard level stop_new_activity; guard mode observe/simulate, nothing executed |
| C13 | replication slot removal verified before access is revoked | passed | simulated | unavailable (not recorded) | passed: left [] |
| C12-sql | revocation of the REPLICATION attribute (new and existing sessions) | passed | simulated | unavailable (not recorded) | simulated: new session slot creation refused 42501; existing session refused at its next decoding call |
| C12-connector | revocation of the connector role: time until new connections are refused | observed | simulated | unavailable (not recorded) | results {'measured': 3}; denial after 65.0-80.0 s (median 70.0) |

![tests](chart-tests.svg)

## 7. Security findings

| kind | id or key | detail |
|---|---|---|
| control | pg.cdc_role.variant_a.super | False [simulated] |
| control | pg.cdc_role.variant_a.createrole | True [simulated] |
| control | pg.cdc_role.variant_a.createdb | True [simulated] |
| control | pg.cdc_role.variant_a.replication | True [simulated] |
| control | pg.cdc_role.variant_a.bypassrls | False [simulated] |
| control | pg.cdc_role.variant_a.forbidden_memberships | 1 count [simulated] |
| control | pg.cdc_role.variant_b.super | False [simulated] |
| control | pg.cdc_role.variant_b.createrole | False [simulated] |
| control | pg.cdc_role.variant_b.createdb | False [simulated] |
| control | pg.cdc_role.variant_b.replication | True [simulated] |
| control | pg.cdc_role.variant_b.bypassrls | False [simulated] |
| control | pg.cdc_role.variant_b.forbidden_memberships | 0 count [simulated] |
| control | pg.cdc_role.variant_c.super | False [simulated] |
| control | pg.cdc_role.variant_c.createrole | False [simulated] |
| control | pg.cdc_role.variant_c.createdb | False [simulated] |
| control | pg.cdc_role.variant_c.replication | True [simulated] |
| control | pg.cdc_role.variant_c.bypassrls | False [simulated] |
| control | pg.cdc_role.variant_c.forbidden_memberships | 0 count [simulated] |
| control | replication_slots.left | 0 count [simulated] |
| control | audit.events | 5 count [simulated] |
| control | audit.denied_or_failed_calls | 0 count [simulated] |
| control | user_managed_keys | 0 count [simulated] |
| finding | S02B-C03-A-1 | unknown [simulated] CDC role, variant A forbidden attribute rolcreaterole |
| finding | S02B-C03-A-2 | unknown [simulated] CDC role, variant A forbidden attribute rolcreatedb |
| finding | S02B-C03-A-3 | unknown [simulated] CDC role, variant A forbidden membership cloudsqlsuperuser (direct) |
| finding | S02B-C03-A-4 | unknown [simulated] CDC role, variant A operation allowed: create_role |

## 8. Failure and recovery

| id | description | status | recovery | recovery time |
|---|---|---|---|---|
| S02B-SIMC-M06@013.5-1 | simulated collection error in M06@013.5: timeout on sql:slots after 1 attempt(s) | simulated | recorded; collection continued; cleanup not affected | unavailable (not recorded) |
| S02B-SIMC-M09-1 | simulated collection error in M09: authorization on monitoring.timeSeries.list after 1 attempt(s) | simulated | recorded; collection continued; cleanup not affected | unavailable (not recorded) |
| S02B-SIMC-M09-2 | simulated collection error in M09: authorization on monitoring.timeSeries.list after 1 attempt(s) | simulated | recorded; collection continued; cleanup not affected | unavailable (not recorded) |
| S02B-SIMC-M09-3 | simulated collection error in M09: authorization on monitoring.timeSeries.list after 1 attempt(s) | simulated | recorded; collection continued; cleanup not affected | unavailable (not recorded) |
| S02B-SIMC-M13-1 | simulated collection error in M13: not_found on sqladmin.instances.list after 1 attempt(s) | simulated | recorded; collection continued; cleanup not affected | unavailable (not recorded) |

## 9. Cost analysis

Reconciliation: pending.

| kind | service | value | currency | period | exchange rate | source |
|---|---|---|---|---|---|---|
| authorized_envelope |  | unavailable (pending; proposed USD 0.50 for S-02B; not authorized) | USD |  |  | doc 36 §7 |
| estimate |  | 0.12 USD [estimated]; gross list prices, doc 36 §7 | USD |  |  | doc 36 §7 |
| billed_gross |  | unavailable (pending; read by the owner after the billing delay; never zero) | USD |  |  | Cloud Billing Reports (owner) |
| credits |  | unavailable (pending; read by the owner after the billing delay; never zero) | USD |  |  | Cloud Billing Reports (owner) |
| discounts |  | unavailable (pending; read by the owner after the billing delay; never zero) | USD |  |  | Cloud Billing Reports (owner) |
| net |  | unavailable (pending; read by the owner after the billing delay; never zero) | USD |  |  | Cloud Billing Reports (owner) |

![costs](chart-costs.svg)

## 10. Cleanup verification

| field | value |
|---|---|
| status | simulated |
| verified by | M13 post-cleanup inventory (simulated): project DELETE_REQUESTED, billing disabled, no instance listed |
| started | 2026-01-01T00:48:00Z |
| finished | 2026-01-01T00:55:00Z |
| residual: instances_left | 0 [simulated] |
| residual: service_accounts_left | 0 [simulated] |
| residual: post_cleanup.billing | disabled [simulated] |
| residual: post_cleanup.instances | unavailable (not collected; post-cleanup read failed (not_found): not proof of deletion) |
| residual: post_cleanup.project | delete_requested [simulated] |
| residual: post_cleanup.service_accounts | none_listed [simulated] |

## 11. Limitations

- simulated: offline rehearsal data, not a measurement; Cloud SQL behaviour is not shown by this document
- every value is simulated: invented for the rehearsal and not a prediction of Cloud SQL behaviour
- C03, C12 and C13 outcomes come from the A-17 synthetic decision code (tools/s02b/synthetic.py)
- independent verification of actions: instance created confirmed, C12 connector role removed confirmed, instance deleted confirmed

## 12. Evidence manifest

Generator tools.s02b.evidence 0.2.0. Every file of this report, with its SHA-256, role and origin, is listed in MANIFEST.json next to it. A hash proves integrity, not that a measurement is true.

| source | role | sha256 |
|---|---|---|
| tools/s02b/campaign_sim.py | original | 0000000000000000000000000000000000000000000000000000000000000000 |

Transformations:

- run record mapped to pdr.cec/1.0 with eef kit 1.0.0 (unchanged)
- Cloud SQL, Monitoring, IAM and audit fragments through eef.providers.gcp.collectors
- EEF-19 collector summaries (tools/s02b/collectors.py) when given: Google API and PostgreSQL sources kept apart
- case outcomes copied; failed and not measured never upgraded
