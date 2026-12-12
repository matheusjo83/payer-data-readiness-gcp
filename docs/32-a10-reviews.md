# 32. A-10 offline reviews

Status: 2026-12-11. Everything here is offline. Nothing is authorized to run on GCP by this
document. Labels: [M] measured, [E] estimate at gross list prices, [H] hypothesis, [D] documentation,
[S] simulation/mock, [P] pending.

## 1. S-01 consolidation (A-10 §5)

- **Count.** 21 cases passed and 1 observational, in the main run plus the supplement (cases 6, 16
  and 20 passed in the supplement) [M]. The two interrupted attempts are **not** counted: attempt 1
  failed on IAM propagation, and the main run's crash left its evidence reconstructed from the
  console log.
- **Traceability.** Main-run evidence `cases-215820.json` and supplement
  `cases-215820-supplement.json` share the run tag; each case says which run produced it (doc 28 §9).
- **Findings kept as recorded.** IAM token-creator propagation took over 1 min [M].
  `http_logging_output` is deprecated in DuckDB 1.5.6; `enable_logging('HTTP')` is the
  replacement [M].
- **Secret renewal on the same connection** with `CREATE OR REPLACE SECRET` works between
  statements [M].
- **Expiry.** The last 200 came at exp+20.6 s and the first 401 at exp+25.9 s, against the
  tokeninfo `exp` [M]. Expired and invalid tokens both returned 401 [M].
- **Integrity.** Catalog and file integrity held after every failure case [M].
- **Failed writes and commits** left 48 incomplete multipart uploads [M].
- **Orphan removal.** `ducklake_delete_orphaned_files` returned HTTP 400 on GCS [M]. Per-object
  deletes worked: 288 × 204 [M].
- **Times.** T0 21:54:10Z; provisioning 126 s; battery 21:58–22:28; supplement 22:30–22:40;
  cleanup 22:40:46–22:41:45; verified 22:42:47 (48.6 min) [M].

## 2. Token renewal strategy (A-10 §6; `runtime/pdr_step/credentials.py`)

| Rule | Why |
|---|---|
| Renew **before** each statement when the remaining life is below estimate + margin 300 s + skew 60 s + latency 15 s | a statement cannot pick up a new secret mid-flight [M: S-01 cases 7, 8] |
| Remaining life computed against nominal `exp` minus skew | the exp+20 s tolerance seen in S-01 is not a margin and is never relied on |
| A statement needing more than one token's life (3 600 s) is refused: split it | no renewal inside a statement exists in DuckDB [D/M] |
| A statement estimate × retries counts toward the required life | retries reuse the same token |
| 401 → renew once; retry only idempotent statements; second 401 = failure "invalid credential or permission, not expiry" | 401 does not distinguish expired from invalid [M] |
| 403 → failure, no renewal | permission, not age |
| Ambiguous (reset, timeout, 5xx, 408, 429) during a commit → reconcile (did it commit?) before any retry | A-07: no automatic re-run on ambiguity |
| Failure while replacing the secret → connection unusable, reconnect | its state is unknown |
| Every failure triggers orphan and multipart cleanup for the statement's prefix | S-01 cases 7, 8, 17 [M] |
| Concurrent statements on one connection share one renewal (lock) | no stampede on the token source |
| Source: metadata server (Cloud Run) or impersonation; never a key | CLAUDE.md |

Long operations, such as compaction or large inserts, are split by partition so that each part
fits. Upstream's statements are unchanged; only the GCP step wrapper chooses where to split.

**Tests.** 13 offline tests in `tests/test_credentials.py`, all [S]. They cover:

- success; renewal failure; a fresh token that is too short; expiry;
- invalid credentials (second 401); 403;
- an ambiguous outcome, with and without reconciliation, plus an interrupted commit;
- idempotent retry; concurrency;
- a failed secret update; a token whose `repr` hides the value.

## 3. Multipart cleanup strategy (A-10 §7; `lifecycle/pdr_lifecycle/multipart.py`)

**Steps**

| Step | Rule |
|---|---|
| Identification | XML API `GET /<bucket>?uploads&prefix=`, paginated (`key-marker`, `upload-id-marker`, `IsTruncated`) |
| Scope | campaign prefix only, never `state/`, `registry/`, `leases/`, `lease-genesis/`, `evidence/`, `claims/`, never another bucket |
| Owner | the bucket and prefix belong to the deployment by the cleanup ownership cross-check (doc 11 §1); the upload itself carries no labels |
| Age and liveness | uploads younger than the maximum statement runtime + 120 s skew are **active**: never aborted |
| Active campaign | refused unless the step wrapper cleans its own failed statement's prefix |
| Abort | `DELETE /<key>?uploadId=`, intent journaled first; 404 = already gone; 429/5xx retried 3× with backoff; 403 and others recorded, the run continues |
| Limits | at most 500 aborts per run, the rest deferred and reported |
| Reconciliation | list again; any old upload left is reported (`remaining_after`) |
| Cleanup integration | `cleanup.Executor(before_bucket=...)`: a bucket is not deleted while uploads remain (test `test_bucket_waits_while_multipart_uploads_remain`) |
| Watchdog | `stale_report`: list only, report-only (the watchdog never deletes data paths) |
| Lifecycle rule | `AbortIncompleteMultipartUpload` with an age condition in days [D] as a backstop on campaign buckets; not relied on |

**Bulk-delete 400.** Cloud Storage documents an S3-interoperable multi-object delete [D].

- **What DuckDB sends** (`tools/spikes/s01_bulk_delete_probe.py`, [S]): `POST ?delete`,
  `Content-Type: application/octet-stream`, no `Content-MD5` or checksum header, `<Quiet>true`
  and no conditional fields.
- **Leading hypothesis H1.** A required header (`Content-MD5` or a checksum) is missing. This fits
  the truncated "Missing required" message [H].
- **Verification.** One request pair, with and without `Content-MD5`, in a future authorized spike.
- **Until then**, orphans are removed one object at a time from the DuckLake dry-run list.
- **Cost of per-object deletes.** Each is one request; per-object deletes are not assumed to cost
  or perform like bulk deletes. At 1 000 orphans this is about 1 000 requests, under USD 0.01 even
  priced as class A [E].

Volume estimates (`multipart.estimate`, gross list prices; part storage until abort plus
list-and-abort requests priced as class A):

| Uploads × parts × MiB | 24 h storage | requests | note |
|---|---|---|---|
| 48 × 1 × 1 (S-01) | USD 0.00003 | 0.0002 | negligible [E] |
| 1 000 × 1 × 5 | 0.003 | 0.005 | [E] |
| 10 000 × 2 × 10 | 0.13 | 0.05 | [E] |
| 100 000 × 10 × 10 | 6.42 | 0.50 | [E]; 30 days unaborted: **192.64**, which is why cleanup aborts and does not wait for lifecycle |

## 4. Bootstrap review (A-10 §9; doc 30): proposal, not authorized

**Gate sequence**

1. Pre-flight (read-only).
2. G-04: two projects, billing, budgets.
3. G-05: plan and apply `roots/bootstrap`.
4. G-06: state migration.
5. G-08 and G-10: plan and apply `roots/guardrails`, then the negative battery.
6. Hybrid-lease self-test.
7. Inventory and evidence.

Each gate is a stop point. Any red stops forward progress.

**Item checklist**

| Item | Proposal |
|---|---|
| Projects | `control`, `campaign`: random suffix, no parent, labels; never "My First Project" |
| APIs | fixed lists (doc 30 §1); enabling creates no resource |
| Resources | buckets state, evidence, genesis; Firestore `pdr-leases` (delete protection on, PITR off); budgets; custom roles and SAs from `infra/iam/policy.json` (43 bindings, 19 roles); no keys |
| IAM | IAM checker G1–G11 at 0 findings; negative battery (403) per identity; Compute default SA Editor removed |
| WIF | **out** (G-07) |
| Genesis markers | created in the self-test only for `selftest-<date>-<n>` ids |
| Watchdog | code deployed **only** in dry-run if at all; act mode is G-11, out. Proposal: do not deploy the watchdog at bootstrap, since nothing billable exists for it to watch |
| Cleanup | not deployed; break-glass is the owner (doc 11 §4, `tools/emergency/emergency.py`) |
| Identities | owner with short-lived user credentials; no automation identity acts during bootstrap |
| Negative permissions | deploy identity without watchdog, cleanup or lease-recovery rights (checker mutations) |
| Duration | 2 h window, planned stop at +100 min |
| Dependencies | the account (Q-03), BRL billing, pinned Terraform and providers, the authorization record |
| Recovery | permanent projects: no automatic deletion; `terraform destroy` of the bootstrap root only on the owner's decision, evidence exported first |
| Acceptance | every gate green; inventory equals the plan; no user keys; budgets visible; self-test cases green |
| Interruption criteria | unexpected resource or API; IAM checker or negative-battery failure; any cost signal above the envelope; the window ending |
| Shutdown plan | if the project stalls (HAPI blocked), `terraform destroy` of `roots/bootstrap` and project deletion are scripted and costed below |

**Cost** [E], gross:

| Item | USD |
|---|---|
| Bootstrap session, including the hybrid-lease validation (< 0.05 of it) | < 0.10 |
| Session envelope (the USD 0.50 **includes** the lease validation) | 0.50 |
| Recurring control plane, idle, per month (separate from the session) | 1.62 (of which images in Artifact Registry: 6 GiB, 0.59) |
| Failure case: a rerun of the session, plus one month idle before teardown | about 0.20 + 1.62 |

**The 0.50 does not cover the monthly 1.62.** That is recurring spend on the bootstrap line
(USD 3.00): about 1.85 months.

**Risk while HAPI blocks C1.** A bootstrapped control plane would sit idle while the HAPI image
stays blocked (11 Criticals; the derived image removes only the KEV). Idle months then consume the
bootstrap line with no experiment to show for it.

**Recommendation: do not bootstrap before the HAPI path is decided.** Either the derived image is
approved with individual analysis of the remaining Criticals, or a policy decision is taken. Then:

- bootstrap **without images** (Artifact Registry empty: about 1.03/month [E]);
- push images only right before C1;
- delete the control plane if the pause exceeds one month.

## 5. S-02 review (A-10 §10; doc 29 §1)

| Item | Review |
|---|---|
| PostgreSQL version | 16, the same major as the local drill (16.16) and upstream; no major change |
| wal2json | Cloud SQL lists wal2json as supported for logical decoding [D]; the exact version is case 2 [P] |
| Logical replication | `cloudsql.logical_decoding=on` needs a restart, counted in the 25-min provisioning [H] |
| Permissions | REPLICATION user in `cloudsqlsuperuser`; a non-REPLICATION negative control; `pg_switch_wal`/`pg_checkpoint` GRANTs are case 4 [P] |
| WAL retention, slots | case 5 (`max_slot_wal_keep_size` settable?) and case 6 (stalled slot, 20 min): storage auto-increase **off**, so a runaway slot fills 10 GiB and stops writes instead of growing the bill |
| Recovery, restart | case 7: slot and `confirmed_flush_lsn` survive a restart [P] |
| IAM propagation | S-01 saw over 1 min [M]: `wait_for_iam` reused |
| Instance cost | `db-custom-1-3840`: 0.0413 + 3.75 × 0.007 = USD 0.0676/h [E] |
| Storage | 10 GiB SSD: USD 0.0023/h [E] |
| Backups | automated backups **off** and PITR **off** for the spike: no backup storage; on deletion no retained backup [D, to verify in the final-state check] |
| Residuals | Cloud SQL deletion is asynchronous; the instance name is reserved for about a week [D]; project deletion follows |
| Cleanup | instance → SA → project; the final-state check lists instances, backups and operations; DELETE_REQUESTED recorded |
| Envelope | nominal 0.14, +30 % 0.18, cleanup to +150 min 0.25 [E]; the envelope 0.50 covers provisioning, run, failures and cleanup, including a full window plus extension: 2.5 h × 0.07 = 0.18 |

**Order.** Recommend **S-02 before bootstrap**. It is independent: a temporary project, like G-08
and S-01. It tests the riskiest unknown of C1, Cloud SQL CDC, and leaves no recurring cost. A
negative result would change the design before any permanent spend. It is not authorized.

## 6. ADR 0013 review (A-10 §12)

The direction and the offline-validation label are kept. There are 22 tests and 30 concurrency
runs. **30/30 is not a formal proof**: it is a sample of interleavings on a mock store.

| Topic | State |
|---|---|
| Partial init | genesis marker without lease: the same owner continues, others refused [S] |
| Lease without marker | refused (`LeaseMissing`), fail closed [S] |
| Fencing | (generation, `updateTime`) pair, every write conditional [S] |
| Admin recovery | separate identity, audit reference required [S] |
| Audit | Cloud Audit Logs data-access for Firestore [H: to enable, cost P] |
| Simultaneous failures | store and history both unavailable → refused [S] |
| Clock skew | expiry never authorizes takeover; proof of inactivity required [S] |
| Retries | conditional writes; a lost response is reconciled by re-reading [S] |
| External operations | **not fenced** by target APIs: intents handed over; residual risk stated (doc 23 §7) |
| Verify-to-operation race | not prevented, made visible (`test_9`); a Firestore transaction cannot include another API |

Authenticated validation is still blocked; it is in the bootstrap self-test (§4).

## 7. Images and HAPI (A-10 §13)

- **Criticals stay blocked.** `deployable` is empty and there is no exception or baseline change.
- **Upstream v9.0.0-1** has 19 Criticals: Tomcat 11.0.22 plus the OpenTelemetry agent [M].
  Rejected.
- **Derived prototype.** Multi-stage, `libbrotli1` from Debian trixie. Scan: 11 → 10 Criticals;
  the **KEV is removed**, nothing is added, other severities are unchanged [M]. Smoke: `/metadata`
  200, gzip, create 201 [M]. The full upstream API regression is [P].
- **Remaining, individual analysis.**
  - Tomcat 10.1.59 (7): the fix is 10.1.62, inside the WAR. A rebuild of HAPI's WAR would be a
    build change [H].
  - OpenTelemetry agent: shipped but not loaded (no `-javaagent`, no `JAVA_TOOL_OPTIONS`). Runtime
    exposure is low (by configuration inspection); the fix is 2.26.1; removing the jar is possible
    in the derived image [H].
  - spring-webmvc 6.2.19 (2): no fix.
- **Generator isolation.** The generator stays isolated and blocked. **Early local dataset
  generation** — generating the synthetic datasets locally before any campaign — is an option that
  avoids running Synthea in GCP. It is not a security exception: the generator never runs in a
  workflow, and the datasets are data, checked by the multiset method.
- **Multiset.** Counter comparison over all 24 files × 3 runs: equal, 609 078 records, 0 duplicate
  occurrences [M]. The method preserves multiplicity, but real duplicates did not exercise it;
  synthetic duplicate tests cover that [S].

## 8. FinOps reductions (A-10 §14)

C1 is not authorized. 4h30 stays a candidate, and the 5.25 triple-fault case exceeds 5.00.

| Reduction | Effect [E] | Coverage |
|---|---|---|
| Phased provisioning: Cloud SQL first, API after the seed | about 20–30 min less API time | unchanged |
| Early shutdown per phase (scale the API to 0 between phases; ADR 0014 makes HAPI separately scalable) | fewer idle instance hours | unchanged |
| Pre-generated datasets (local Synthea, §7) | no generator job in GCP; −10–15 min | unchanged; multiset-checked |
| Pre-built, scanned images pushed just before C1 | no build in the window | unchanged |
| Fewer simultaneous dependencies (S-02 separate, C1 without spike work) | less failure exposure inside C1 | unchanged |
| Split the campaign (C1a functional, C1b failure checks) | each window shorter; a failure costs less | unchanged; two evidence sets |
| Cleanup optimization (multipart abort, per-object orphans, async deletes reconciled) | shorter tail, no residual storage | unchanged |

The lines are unchanged:

| Line | USD |
|---|---|
| bootstrap | 3 |
| C1 | 5 |
| spikes | 7 |
| performance | 15 |
| failures | 10 |
| reserve | 10 (not authorized) |

Envelopes are not spending.

## 9. Recommended experiment order

1. Financial reconciliation (G-08, S-01; from 2026-12-12T22:42Z).
2. **S-02** authenticated (temporary project; envelope 0.50).
3. HAPI decision: derived image plus individual analysis, or policy.
4. ADR 0014 decision; then S-03 authenticated (temporary project).
5. Bootstrap (without images), WIF (G-07).
6. Images pushed (G-12), then C1 (phased; possibly split).

Exposure if 2 and 4 were authorized: 2.17 + 0.50 + 0.50 = 3.17 ≤ 7.00 (spikes line) [E].

## 10. Article evidence (A-10 §17)

S-01 findings recorded as observations on this setup (DuckDB 1.5.6, Cloud Storage XML API,
us-central1, one day), not generalized:

- the bearer-token tolerance after `exp` [M];
- 401 is identical for expired and invalid tokens [M];
- OAuth revoke does not apply to impersonated tokens [M];
- incomplete multipart uploads after failed statements [M];
- `ducklake_delete_orphaned_files` 400, with cause H1 [H];
- the HTTP log exposes `Authorization` [M];
- IAM propagation over 1 min [M].

**Cross-cutting candidate improvements**, recorded and not implemented elsewhere: multipart
cleanup and a credential guard for the AWS/Azure implementations; an HTTP-log ban in upstream
guidance. These are candidates only. No change to AWS, Azure or the upstream repositories.
