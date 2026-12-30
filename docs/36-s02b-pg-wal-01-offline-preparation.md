# S-02B and PG-WAL-01: offline preparation (A-17)

Status: **offline preparation only.** Nothing here authorizes S-02B. The authenticated campaign,
any new API, identity, role, budget or resource needs its own owner decision (G-14, and G-11 for
any watchdog action). No GCP, AWS or Azure call was made in A-17.

**Update 2026-12-30:** [doc 108](108-s02b-offline-review.md) corrects the time of C12, the watcher, the cleanup, the estimate and the entry conditions. Where they differ, doc 108 applies.

Labels: [M] measured on Cloud SQL (S-02, 2026-12-12); [L] local PostgreSQL drill (A-17, not
Cloud SQL); [D] vendor documentation or price snapshot; [E] estimate at gross list prices;
[H] hypothesis; [P] pending.

Code: `tools/s02b/` (standard library; `local_drill.py` alone needs psycopg). Tests:
`tests/test_s02b.py`, `tests/test_eef18_regression.py`. Evidence of the local drill:
`docs/evidence/s02b-offline/local-drill.json` [L].

## 1. Baseline and preflight

- `main` = `b232b6d` (A-16.1 squash of PR #5). Clean tree, one worktree, no open PR.
- Application release v0.4.0 (Latest). Kit `eef-kit-v1.0.0` (tar SHA-256 `70718580dc69…`),
  contract `pdr.cec/1.0`.
- `protect-main` requires `python`, `terraform`, `checkov` and `images`.
- Branch `s02b-wal-offline` from `origin/main`.
- `eef/` is unchanged. `git diff origin/main -- eef/` is empty, and K9 passes.

## 2. S-02 reconciliation (doc 33 §8.7; nothing reclassified)

| Case | S-02 result | Cause | Offline fix | Fix status | Still to prove on Cloud SQL |
|---|---|---|---|---|---|
| C01, C02, C04, C07, C08, C09, C11 | passed [M] | — | — | — | — |
| C05 | observed [M]: `pg_switch_wal` denied even to `postgres` | Cloud SQL restriction | upstream drill adaptation recorded | — | — |
| C06 | observed [M]: settable flags; `max_slot_wal_keep_size` ≥ 102 400 MB | Cloud SQL limits | used in §4 | — | — |
| C10 | observed [M]: about 4.05 GiB/h for the bounded write loop, 604 s | — | — | — | the rate at upstream's own workload |
| C03 | **failed** [M]: the Admin-API user `legacy` could `CREATE ROLE` | Admin-API users are members of `cloudsqlsuperuser` (CREATEROLE, CREATEDB) | variant B (SQL `CREATE ROLE`) and recursive membership checks (`privileges.py`) | B checked locally [L] | whether `postgres` on Cloud SQL can create a plain role with REPLICATION, and whether the result carries no hidden membership |
| C12 | **not measured** (revocation time) [M]: one query ran before the new proxy was listening and was counted as a denial | method artifact | listener gate, a control proxy, confirmed denials, and an infrastructure classifier (`revocation.py`, `errors.py`) | tested on fakes; the NOREPLICATION part checked locally [L] | the propagation time of the connector role removal |
| C13 | **not verified** [M]: every error was reported as "unreachable" | classifier defect | real error classes, fixed order, no forcing (`slots.py`) | slot errors 42704, 42501 and 55006 classified on a real server [L] | the drop as owner and as `postgres` on Cloud SQL |

The S-02 offline fixes in `tools/s02/` (doc 33 §8.7) stay unchanged as the record of that run.
S-02B uses the new package. Hypotheses that are **not validated** are:
- that variant B removes the `cloudsqlsuperuser` membership on Cloud SQL;
- that IAM database users (variant C) can hold REPLICATION;
- the connector propagation time;
- the full-disk behaviour of Cloud SQL.

## 3. C03, C12 and C13 design

### 3.1 C03 least privilege (`tools/s02b/privileges.py`)

| Variant | Creation | Expected attributes | Expected memberships | Status |
|---|---|---|---|---|
| A | Admin API `users insert` (S-02 path) | CREATEROLE, CREATEDB [M] | `cloudsqlsuperuser` [M] | fails C03 [M] |
| B | `CREATE ROLE <cdc> LOGIN REPLICATION NOSUPERUSER NOCREATEDB NOCREATEROLE NOBYPASSRLS`, run by `postgres` | LOGIN, REPLICATION only | none | passes locally [L]; Cloud SQL [H] |
| C | IAM database authentication (`CLOUD_IAM_SERVICE_ACCOUNT` user) | to measure | `cloudsqliamserviceaccount` (allowed) [D] | [H]; REPLICATION for IAM users to be verified |

The evaluation fails the variant on any of:
- a forbidden attribute (superuser, createrole, createdb, bypassrls);
- a missing LOGIN or REPLICATION;
- a forbidden membership, found recursively through `pg_auth_members` and reported with its depth (`cloudsqlsuperuser`, `pg_read_server_files`, `pg_write_all_data`, `pg_signal_backend` and others);
- a denied operation that did not fail with 42501. Any other error is not proof of a denial.

The denied operations are `CREATE ROLE`, `CREATE DATABASE`, `ALTER SYSTEM` and `GRANT pg_signal_backend`. An unexpected membership is a review note, not a failure.

**Recommendation:** B first, then C, and A never.

**Minimal CDC privileges.** The user needs:
- LOGIN and REPLICATION;
- `CONNECT` on the database;
- `USAGE` on the upstream schema;
- `SELECT` on the replicated tables, for the snapshot.

No other privileges are needed. The slot owner can drop its own slot. `pg_checkpoint` stays optional (C05).

**Local drill [L]:**
- variant A, imitated by a role with CREATEROLE, CREATEDB and membership of a local `cloudsqlsuperuser`, failed with five findings;
- variant B, created by a non-superuser admin role, passed, with all four denials returning 42501.

This shows the evaluation code works. It does not show Cloud SQL behaviour.

### 3.2 C12 revocation (`tools/s02b/revocation.py`, `errors.py`)

**Probes**, each a fresh `SELECT 1` unless noted:
- the existing session;
- a new connection through the existing client proxy;
- a new connection through a **fresh** client proxy, started after the revocation (the decisive probe);
- a control connection through a proxy of the admin identity.

**Health gate.** Three consecutive OK results on the decisive and control probes are required before any revocation. If the gate fails, nothing is revoked and the result is `not_measured`.

**Error classes.** Results are classified with this priority:

| Class | Group |
|---|---|
| proxy not listening | infrastructure |
| connector authorization denied | proxy log marker |
| instance unavailable (57P01/57P03 or markers) | infrastructure |
| authentication failed (28000/28P01, or the libpq message without SQLSTATE found in the drill) | — |
| SQL permission denied (42501) | — |
| object missing (42704) | — |
| object in use (55006) | — |
| timeout | infrastructure |
| network (class 08 or markers) | infrastructure |
| other | — |

**Success.** The first of two consecutive denials on the fresh proxy, with the control OK at the same instants.

**Results:**
- `measured`: outcome observed, with the seconds to denial;
- `not_observed_within_timeout`: outcome observed, reported as "≥ 300 s"; requires every usable probe OK up to the timeout;
- `inconclusive_infrastructure`: more than 50% of decisive probes unusable, which includes any probe taken while the control failed;
- `inconclusive`: for example, one unconfirmed denial;
- `not_measured`: the gate failed, the revoke call failed, or the deadline was hit.

Infrastructure failures are never counted as denials.

**Timing.** Probes run every 5 s, up to 300 s per repetition.

**Sequence:**
1. NOREPLICATION: immediate. The existing session is tested at its next decoding call, and new sessions at slot creation.
2. Connector role removal, three repetitions, reported as min, median and max over measured results only, with every result counted.

**Local [L]:** after `ALTER ROLE … NOREPLICATION`, the existing session's next `pg_logical_slot_peek_changes` and a new session's slot creation were both refused with 42501. The connector part cannot be reproduced locally.

### 3.3 C13 slot removal (`tools/s02b/slots.py`)

**Order:**
1. Consumer stopped.
2. Connectivity check.
3. List the slots, with retained bytes.
4. Drop each slot as its owner. On 42501, drop it as `postgres`.
5. Check connectivity again.
6. List again and count the walsenders.
7. Only then revoke REPLICATION and `cloudsql.client`.

Dropping the slots after revoking would leave nobody with a valid path to remove them.

**Rules:**
- An active slot is not forced. It is recorded as `object_in_use` and the case fails, because terminating a backend is a separate decision.
- A missing expected slot gives `partial`.
- No slot and none expected gives `not_measured`.
- Infrastructure errors before or after give `not_verifiable`.
- Slots left gives `failed`.
- `passed` requires no slot left, no walsender, and connectivity proven after the drop.

**Local [L]:**
- drop of a missing slot: 42704 (object missing);
- slot creation without REPLICATION: 42501;
- drop of a slot streamed by `pg_recvlogical`: 55006 (object in use), and the case failed without forcing;
- after the consumer stopped, the case passed with 0 slots left.

## 4. PG-WAL-01 (`tools/s02b/wal_guard.py`)

### 4.1 Inputs and limits

**Inputs:**

| Input | Source |
|---|---|
| Disk quota and disk used | Cloud Monitoring `database/disk/quota` and `bytes_used` (M08 in §6) |
| Database size, slots, retained WAL, `wal_status`, `active` | read-only SQL |

Without Monitoring, the guard uses an SQL **lower bound**: database size plus retained WAL plus a 2 GiB allowance for base WAL, system files and temporary files. This figure is labelled estimated.

**Fixed facts:**
- auto-resize stays off, so the disk is a hard ceiling and cost cannot grow;
- `max_slot_wal_keep_size` cannot be set below 100 GiB on Cloud SQL [M, C06], so it gives no protection on a 10 GiB disk;
- the campaign window is 2 h.

**Limits of extrapolation.** The 4.05 GiB/h figure describes one bounded write loop over 604 s [M]. Upstream's workload rate is unknown. Two limits follow:
- a constant-rate extrapolation is a **hypothesis** (`extrapolation: true`);
- the time-based trigger uses only a rate measured in the current run, over at least 60 s and 3 samples.

The planning rate, 8.1 GiB/h (2 × 4.05) [H], is reported for information but triggers nothing. Otherwise the guard would stop the campaign before it started.

### 4.2 Thresholds (the first to fire wins)

| Level | Disk used | Inactive slot retained | Measured time to the cleanup line (80%) | Proposed action (never executed) |
|---|---|---|---|---|
| alert | ≥ 50% | ≥ 1 GiB | ≤ 90 min | notify; keep sampling |
| stop new activity | ≥ 65% | ≥ 2 GiB | ≤ 45 min | start no new case; prepare evidence export |
| early cleanup | ≥ 80% | — | ≤ 20 min | export evidence now and start cleanup (owner or runbook, never the guard) |

Two more conditions force stop new activity:
- unknown quota or usage;
- `wal_status` of `unreserved` or `lost`.

**Justification** (worst-case planning rate, 10 GiB disk):
- from 80% to 100% is 2 GiB, about 15 min at 8.1 GiB/h [H]. That is longer than evidence export (≈ 5 min) plus the start of cleanup, since S-02 deleted its instance in 1m42s [M];
- from 65% to 80% is 1.5 GiB, about 11 min;
- the alert at 50% leaves about 37 min at the worst rate;
- the 1 GiB and 2 GiB slot limits catch a stalled slot long before the disk does at the C10 rate, about 15 and 30 min [H];
- Cloud SQL full-disk behaviour is unknown [H], so 100% must never be reached.

### 4.3 Modes

Only `observe` and `simulate` exist; any other mode raises an error. Every assessment returns `executed: false`. The module has no database driver, subprocess, network or cloud import, and the tests enforce this. The read-only queries all start with `SELECT`.

A simulated replay at 8.1 GiB/h escalates monotonically to early cleanup. Any destructive watchdog action stays under G-11.

## 5. EEF integration (`tools/s02b/evidence.py`)

The kit 1.0.0 core and the GCP adapters are used unchanged. The S-02B run record maps to `pdr.cec/1.0` as follows:

| S-02B evidence | pdr.cec/1.0 | Adapter or source |
|---|---|---|
| Preflight, provisioning, inventory, effective configuration, sampling, functional tests, export, cleanup, post-cleanup audit, financial reconciliation | `lifecycle.checkpoints` (all 13; missing ones become `not_collected`) | run record |
| Events and durations | `lifecycle.events`, checkpoint `duration` | journal; Cloud SQL operations |
| Effective configuration, flags, slots | `platform.gcp`, `configuration` | `n_cloud_sql` |
| Privileges (C03) | `tests[C03]`, `security.controls[pg.cdc_role.variant_*.*]`, `security.findings` | `privileges.py` |
| Connectivity and revocation (C12) | `tests[C12-sql]`, `tests[C12-connector]`, metric `revocation.connector_denial` | `revocation.py` |
| Slots (C13) | `tests[C13]`, `security.controls[replication_slots.left]` | `slots.py` |
| WAL and disk | metrics `wal.retained`, `wal.retained_growth`, `wal.minutes_to_cleanup_line` (hypothesis), `db.disk.bytes_used` | SQL; `n_monitoring` |
| Identities and keys | `security.controls` | `n_iam` |
| Audit | `security.controls[audit.*]` | `n_logging_audit` |
| Failures and recovery | `failures` | run record |
| Cleanup and independent audit | `cleanup` (residuals), checkpoint `post_cleanup_audit` | inventory |
| Costs | `costs.entries`: envelope (pending until authorized), estimate, and billed_gross, credits, discounts and net (pending, never zero) | §7 |

**Mapping rules:**
- A failed or not-measured case is never upgraded.
- A simulated record yields `collection_mode: simulated`, status `simulated` everywhere, and a leading limitation.

**Fixture.** `tests/fixtures/s02b/cec-simulated.json` is generated by `tools/s02b/synthetic.py`. It passes K1–K9, and its report scans clean. It lives outside `eef/fixtures/synthetic` (kit content).

**Authenticated integration (proposal only).** The same `build()` would take raw responses of the M03, M08, M10 and M12 reads in §6, saved before cleanup. Nothing collects them yet (backlog EEF authenticated collectors).

## 6. Authenticated collection matrix

The full matrix is in `tools/s02b/collection_matrix.json` (14 entries with every required column). Since A-20 every entry names
its collector (`implemented_by`; offline, simulated transports; doc 38 §3). Summary:

| Evidence | API | Permission | Identity | Level | Cost | Timing |
|---|---|---|---|---|---|---|
| Preflight, budget | Resource Manager, Billing, Budgets, Service Usage | read | owner | required | [D] no charge listed, to verify | preflight (fail closed) |
| Configuration, users | Cloud SQL Admin | `cloudsql.instances.get`, `users.list` | admin SA | required | [D] | during and before cleanup |
| Privileges, slots, WAL | SQL (read-only) | LOGIN as `postgres` | postgres | required | within instance runtime | during |
| Probes | Auth Proxy | `cloudsql.instances.connect` | client and admin SA | required | within runtime | during |
| Disk used and quota | Monitoring `timeSeries.list` | `roles/monitoring.viewer` | **new evidence SA** | required | about USD 0.00015 [E] | every 60 s; last read before cleanup |
| CPU, memory, connections | Monitoring | same | evidence SA | optional | about 0.0006 [E] | during |
| Admin Activity audit | Logging `entries.list` | `roles/logging.viewer` | evidence SA | required | [D] no charge; recorded as null, never 0 | before cleanup and after instance deletion |
| Data Access audit | — | privateLogViewer | — | optional | [P] ingestion cost | **not recommended** |
| Keys and identities | IAM | list | owner | required | [D] | provisioning and after cleanup |
| Definitive cost | Billing Reports (console) | owner | owner | required | none | days later |

**New items needing owner approval** (none is granted here):
- enabling `monitoring.googleapis.com` and `logging.googleapis.com` in the temporary project;
- a new keyless evidence SA, impersonated by the owner;
- `roles/monitoring.viewer`, `roles/logging.viewer` (and optionally `roles/cloudsql.viewer`) on that project only.

The following are never proposed:
- Owner or Editor roles;
- service account or HMAC keys;
- privateLogViewer;
- a billing export;
- organization policies.

The S-02 gaps (doc 33 §8.10) are closed by M08 (disk, WAL context) and M10 (audit, independent time of the C12 role removal).

## 7. Finance (`tools/s02b/estimate.py`) [E], gross list prices

| Scenario | Instance minutes | USD |
|---|---|---|
| planned (8 provisioning + 45 cases + 6 export + 3 cleanup) | 62 | 0.0722 |
| full 2 h window | 120 | 0.1398 |
| emergency cleanup end | 150 | 0.1747 |
| emergency + 60 min failed first instance | 210 | 0.2446 |
| Monitoring reads (≈ 300 series) | — | 0.00015 |
| **worst case** | — | **0.2448** |

The instance costs USD 0.0699/h: db-custom-1-3840 plus 10 GiB SSD, from `cost/prices.us-central1.json`.

**Evidence collection.** The incremental cost is the 6 min export inside the runtime (≈ 0.007) plus Monitoring reads.

**Pending [P]:**
- any API-enablement charge, of which none was found in the snapshot;
- Auth Proxy egress, below 0.01 [E].

**Conclusion.** The proposed **USD 0.50 / 2 h envelope is sufficient**, with about 2× margin over the worst case. If authorized, line exposure is 2.67 + 0.50 = **3.17 of 7.00**.

**Preserved:**
- the USD 50 global limit;
- the spike line;
- the untouched reserve (10.00);
- cleanup never stops for a financial limit;
- costs of G-08, S-01 and S-02 stay pending, with no authenticated billing read and the next reconciliation not before 2026-12-15T23:13Z.

No alternative envelope is needed. If the owner wants a smaller one, USD 0.30 still covers the worst case, but with little margin.

## 8. S-02B runbook (NOT authorized)

> **Superseded by the definitive runbook in doc 39 §8 (A-21).** This section is kept as the A-17/A-20 design record.

**Objectives:** C03 with a passing variant; the C12 time distribution; C13 verified; the WAL rate at upstream's workload; the guard thresholds observed in report-only mode; and EEF evidence exported before cleanup.

**Hypotheses to test:** the variant B and C behaviours (§2), the connector propagation time ≤ 300 s, and upstream's rate below 4.05 GiB/h.

**Entry criteria:**
- G-14 approved, with the envelope and the new API and role list;
- costs of the earlier runs read, or explicitly waived by the owner;
- the suite green;
- an isolated gcloud configuration;
- no credentials in the repository or chat;
- the watcher ready;
- the budget created before the instance (fail closed);
- (A-20) EEF-20 sanitization in place: every evidence file written through `EvidenceSanitizer.persist()` (doc 38 §4);
- (A-20) the DuckDB 1.5.6 suite green in the campaign venv, `test_credential_guard` included (doc 38 §2);
- (A-20) the evidence identity's permission names verified in a dry run (doc 38 §5).

**Implemented components (A-20, offline):** collectors M01–M14 (`tools/s02b/collectors.py`), bounded API client
(`tools/s02b/api.py`, live transport refused until G-14), guard inputs and time budget (`tools/s02b/wal_metrics.py`),
evidence identity spec (`tools/s02b/identity.py`), simulated campaign (`tools/s02b/campaign_sim.py`). Doc 38.

**Minimal resources:**
- a temporary project, with no organization;
- one db-custom-1-3840 instance, 10 GiB SSD, auto-resize off, PostgreSQL 16, `cloudsql.logical_decoding=on`;
- three keyless SAs (admin, client, evidence);
- the Auth Proxy, run locally.

**APIs:** sqladmin, plus monitoring and logging (new), and the S-02 set. Identities and permissions are as in §6.

**Configuration:** S-02 flags; `max_slot_wal_keep_size` left at -1, since it provides no guardrail.

**Test sequence** (times from T0):

| Time | Step |
|---|---|
| 0–10 min | preflight, project, budget, instance (checkpoints preflight, provisioning, inventory, configuration) |
| 10–20 min | C03 variants A, B, C; matrix of attributes and memberships |
| 20–35 min | upstream workload with one stalled slot; watch the guard report every 30 s (C10b) |
| 35–40 min | C13 (consumer stopped; drop; verify) |
| 40–55 min | C12: NOREPLICATION, then connector removal ×3 (re-grant between repetitions) |
| ≥ 55 min | no new case; evidence export (Monitoring, audit, SQL snapshots) **before** cleanup |
| 60–70 min | cleanup: instance, SAs, project deletion; independent inventory and audit |

**EEF checkpoints** are recorded at each step boundary, with the document built by `tools/s02b/evidence.py`.

**Time limits:**
- no new case after +75 min;
- window 2 h, including cleanup;
- emergency end +150 min for cleanup only.

**Financial limits:** envelope 0.50; budget alerts in the temporary project; cleanup never stops for a financial reason.

**Stop the writer** (A-20 time budget, doc 38 §6) when the guard reaches `stop_new_activity`: at the planning rate the
cleanup line alone leaves too little room before the disk is full, because cleanup does not stop WAL growth until the
writer stops or the instance is deleted. Stale or missing disk metrics count as unknown capacity (stop new activity).

**Interrupt and go to cleanup** on any of:
- the guard reaching early cleanup;
- a credential exposure;
- a resource outside the project;
- a budget alert above 0.40;
- an unexpected IAM change;
- more than 2 reprovisionings;
- the watcher lost for 5 min.

**Cleanup:** as S-02, independent of all limits, with project deletion as the final step.

**Independent verification:** after cleanup, the owner's identity lists:
- instances (0);
- SAs (0);
- user-managed keys (0);
- the project state;
- the Admin Activity entries for deletes.

**Success criteria:**
- C03 passes for at least one variant, with every denial returning 42501;
- C12 gives three repetitions, each measured or "not observed ≥ 300 s", with no infrastructure-only result;
- C13 passes;
- the rate [M] is measured over ≥ 10 min;
- the guard levels fire at their thresholds;
- every required matrix entry is collected before cleanup;
- no residue.

**Partial or inconclusive:**
- a case blocked by infrastructure is `not_measured` or inconclusive, never passed;
- missing optional evidence makes the run partial, not failed.

**Fit in one campaign.** The sequence needs about 60–70 min within a 2 h window, so C03, C12 and C13 fit in one short campaign. Order matters:
- C03 first, because it creates the users;
- C13 before C12, because slots must be dropped before access is revoked;
- C12 last, because it removes access.

**Controls kept:** isolation, sanitization of every output (fail-safe scan; EEF-20 before persistence since A-20), no credential persistence, journal redaction, and collection never blocking cleanup.

## 9. Sequencing proposal (no gate changed)

| Item | Real dependency | Shares work with | Proposed order |
|---|---|---|---|
| PG-WAL-01 offline | none | S-02B | done offline here |
| EEF authenticated collectors (M03, M08, M10, M12 savers) | S-02B matrix approval | S-02B, S-03, C1 | implement offline before S-02B, so evidence is collected once |
| S-02B | G-14, cost reading or waiver, collectors | PG-WAL-01 | 1 |
| v0.5.0 local equivalence | none in the cloud | C1 | can run offline in parallel |
| HAPI and generator security | own blocks (unchanged) | S-03 | before S-03 |
| S-03 | ADR 0014, HAPI decision, S-02B result (CDC user model) | C1 | 2 |
| Bootstrap, then WIF | G-07, SD-01 | C1 | after S-02B; bootstrap before WIF |
| C1 | all above | — | last |

To reduce rework, the collectors and the CDC user model (variant B or C) should be settled by S-02B before S-03 and C1 reuse them.
