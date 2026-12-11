# 28. S-01 authenticated: DuckDB/DuckLake against real Cloud Storage (A-09 §5)

Status: 2026-12-11. **Executed 2026-12-11 21:54–22:42Z, project deleted (DELETE_REQUESTED, billing
off).** Results in §9; evidence in `docs/evidence/v0.3.0/s01/`. Cost pending (ledger). Authorization:
A-09 §5 + §18 (G-04 for one temporary project, S-01 execution, cleanup of its resources). It does
not authorize anything else (hybrid lease validation, S-02, S-03, bootstrap and the rest stay blocked).

## 1. Scope

DuckDB 1.5.6 + DuckLake (upstream pins) run **locally**. They use one bucket in a new temporary
project and get short-lived impersonated tokens for three keyless service accounts. There is no
Cloud Run, Cloud SQL, Compute Engine or Artifact Registry. There is no HMAC and no WIF. The DuckLake
catalog is a local file: the catalog database is S-02/S-03 scope. This spike tests the object store
side only.

| Resource | Detail |
|---|---|
| project | `pdr-s01-<6 hex>`, label `pdr-spike=s01`, no parent, own budget |
| APIs | storage, iam, iamcredentials, cloudbilling, billingbudgets (nothing else) |
| bucket | us-central1, uniform access, public access prevention, soft delete 0, lifecycle `AbortIncompleteMultipartUpload` after 1 day (backstop only, see §6) |
| identities | `writer` (custom role: objects create/get/list/delete, multipartUploads create/abort/list/listParts, bucket-scoped), `reader` (objects get/list), `denied` (no data role) |
| impersonation | the owner's account gets `roles/iam.serviceAccountTokenCreator` on these three accounts only; tokens from `gcloud auth print-access-token --impersonate-service-account --lifetime` |
| budget | BRL 2.50, filtered to the project, alerts 50/90/100 %. This is a notification, not a cap. USD 0.50 at a deliberately low 5.0 BRL/USD [H], so the alert fires no later than the USD figure |

Every command runs with the isolated configuration (`~/.config/pdr-s01-gcloud`) and an explicit
`--project=`. Commands that name any other project, and every key, HMAC, Owner/Editor, Cloud Run, SQL,
Compute or Artifact Registry pattern, are refused by `spike.py` (tests: `tests/test_s01.py`). The
`denied` identity only checks refusals.

## 2. Pre-flight (A-09 §5.3)

| Item | How |
|---|---|
| account | `spike.py preflight`: the authenticated account equals the confirmed one (redacted in evidence) |
| billing account | open; currency BRL (budget in BRL) |
| exclusive project | new random id; refused if it collides; existing projects listed, never touched; the G-08 project must not be ACTIVE (it is not restored) |
| region | us-central1 |
| estimate and envelope | §4 |
| identities, permissions, APIs | §1 (dry-run: `spike.py plan`) |
| scripts | `spike.py`, `cases.py`, `client.py`, `cleanup.sh`, `deadline.sh`; offline tests pass |
| inventory | `spike.py inventory --label before/after-provision/after-cleanup` |
| cleanup and emergency | §7, §8 |
| interruption criteria | any refusal by the guard; an unexpected resource; the budget alert; provisioning not done by T0+20 min; any token value found in output |
| evidence | §9 |
| environment | runs outside the Checkov environment (SD-02); `PDR_S01_PYTHON` is the DuckDB venv |

## 3. Cases (A-09 §5.5)

Program: `tools/s01/cases.py`. Phase A uses valid tokens. Phase B uses real expiry: four
programs run in parallel, each with its own 300 s token, timed so that the expiry falls about 60 %
into a statement measured in phase A. Phase C covers new connections, integrity, orphans and
negatives. Tokens never appear on a command line or in the environment. They reach the client on
stdin and are searched for in every output afterwards.

| # | Case | Identity | Expected | Note |
|---|---|---|---|---|
| 1 | authenticated read | writer | rows | |
| 2 | write | writer | object | |
| 3 | DuckLake catalog creation | writer | attached | local catalog, data on GCS |
| 4 | data commit | writer | snapshot + files | |
| 5 | read after commit | writer | 20 000 rows | |
| 6 | expiry during read | writer, 300 s | statement fails | external file cache off |
| 7 | expiry during write | writer, 300 s | fails part-way; objects left | 300 partition files, one thread |
| 8 | expiry during DuckLake commit | writer, 300 s | no snapshot; orphan files | |
| 9 | token renewal | writer, new token | succeeds | |
| 10 | secret update on the same connection | writer | succeeds without reconnecting | |
| 11 | recovery through a new connection | writer | catalog readable | new process |
| 12 | catalog integrity after failure | writer | snapshots and counts exact | |
| 13 | integrity of persisted objects | owner | every catalog file exists with its size | JSON API |
| 14 | idempotent retry | writer | rows exactly once | |
| 15 | concurrency | 2 writers + reader | all succeed | |
| 16 | interrupted multipart upload | writer, 300 s | fails; incomplete upload; no object | 16a: valid-token baseline |
| 17 | orphan identification | writer; owner | listed | `ducklake_delete_orphaned_files` dry run; XML `GET ?uploads` |
| 18 | safe removal of incomplete uploads | owner | gone; table intact | §6 rule |
| 19 | read served by cache | expired token | recorded only | **a cache success is not authentication** |
| 20 | read that must reach storage | expired token | 401/403 | |
| 21 | no credentials in logs | — | none found | HTTP logs, journal, outputs, evidence |
| 22 | negative permissions | reader, denied, invalid, revoked | refused, codes compared | expired (6/20) vs revoked vs invalid |

Classification: `pass`, `fail`, `recorded`, or `not provoked`. `not provoked` means the
statement ended before the expiry. It is reported as such and is never counted as a pass. "No
commit" is never read as "no residue": cases 7, 8 and 16 list what stayed.

## 4. Cost and envelope (A-09 §5.1, §14)

Estimate, gross list prices, us-central1 [E]:

- Storage: below 100 MB for under 2 h, about USD 0.0003.
- Class A operations: about 5 000 writes, lists and multipart operations, about USD 0.025.
- Class B operations: about 10 000, about USD 0.004.
- Egress to the local machine: about 200 MB of reads, about USD 0.02 to 0.03. Internet egress is
  priced per GB, and the first tier is not assumed free.

The nominal total is **below USD 0.10**; with a failure case it stays below USD 0.15. Envelope:
USD 0.50. Line check: G-08 1.67 (pending, **not zero**) plus S-01 0.50 = **2.17 ≤ 7.00**
(spikes line). The USD 10 reserve is untouched. Budget alerts are not a stop. The stop is the
deadline schedule (§5) and cleanup, which is never skipped for budget reasons.

## 5. Deadlines (A-09 §5.4; fixes the G-08 2 h / 150 min mismatch)

T0 is the moment `deadline.sh` starts, before the first resource. The 2 h window includes
provisioning, tests and planned cleanup. The extension after it is for cleanup only.

| Deadline | From T0 | Enforced by |
|---|---|---|
| provisioning done | 20 min | `spike.py provision` refuses later |
| tests: stop new tests | 80 min | `spike.py cases` refuses to start and checks between phases |
| planned cleanup start | 85 min | watcher marker; operator runs `cleanup.sh` |
| automatic cleanup | 95 min | watcher runs `cleanup.sh` unless it already finished |
| planned cleanup done | 105 min | 15 min margin inside the window |
| window end | 120 min | |
| emergency recovery end | 150 min | watcher retries cleanup only (every 30 min), then logs an alarm for manual action (§8) |

## 6. Orphan multipart uploads (A-09 §5.6)

| Point | Answer |
|---|---|
| identification | XML API `GET /<bucket>?uploads[&prefix=]`: key, upload id, initiation time; `?uploadId=` lists parts |
| permissions | `storage.multipartUploads.list` / `listParts` to find; `abort` to remove (writer role; the owner in cleanup) |
| residual cost | parts are billed as storage until the upload completes or is aborted [D]; for this spike that is MB-hours, about USD 0 |
| lifecycle | `AbortIncompleteMultipartUpload` with `age` in days; minimum 1 day, so it is a backstop, never the cleanup |
| deadline | the job's maximum runtime: only uploads **initiated before** the failure, **under the case prefix**, by this run |
| explicit cleanup | case 18 (abort by rule) and `cleanup.sh` (abort everything in the spike bucket before deletion) |
| risk to legitimate uploads | an abort of a running upload fails that writer. Hence the prefix plus initiation-time rule, and no aggressive lifecycle (an age shorter than the longest step would abort live uploads in campaigns) |
| recovery | the failed statement is retried after renewal (case 14); data of an aborted upload never reached the catalog |
| campaign isolation | campaign-scoped prefixes; listing is bucket-wide, so the rule filters by prefix explicitly |

## 7. Cleanup (A-09 §5.7)

`tools/s01/cleanup.sh <project>` is independent of `spike.py`. It refuses unless the id matches
`pdr-s01-xxxxxx`, the label is `pdr-spike=s01`, and the project has no parent. Steps, in order:

1. Abort incomplete uploads.
2. Remove objects.
3. Delete the bucket.
4. Delete the service accounts (their grants go with them).
5. Delete the custom roles.
6. Delete the budget.
7. Delete the project.
8. Run the final inventory.

The intent is recorded before deletion, and the evidence is written before cleanup. After cleanup,
`gcloud auth revoke` runs on the isolated configuration, and the local working files (HTTP logs,
catalog) are deleted after the leak search. DELETE_REQUESTED is not final deletion: the project
stays recoverable for about 30 days [D] and is never restored.

## 8. Emergency

If cleanup has not finished by T0+150 min, the watcher stops retrying and logs an alarm. The owner
or agent then runs, by hand:

- `cleanup.sh`, after inspecting its log;
- `gcloud billing projects unlink <project>` if the project is still ACTIVE.

That is the last-resort stop of charges. Nothing else is touched.

## 9. Results (measured, 2026-12-11; class A: real Cloud Storage, local DuckDB 1.5.6, synthetic data)

### 9.1 Timeline (T0 = watcher start)

| Phase | UTC | From T0 | Deadline |
|---|---|---|---|
| T0, pre-flight (10/10 OK) | 21:54:10 | 0 | |
| provisioning (17 commands, all rc 0) | 21:54:28–21:56:34 | 2.4 min | 20 min |
| attempts 1–2 stopped early (§9.4) | 21:57–21:58 | | |
| main battery | 21:58:20–22:28:28 | to 34 min | |
| supplement | 22:30:36–22:40:10 | to 46 min | stop new tests 80 min |
| cleanup | 22:40:46–22:41:45 | 47.6 min | start 85, planned end 105 |
| verified final state, credentials revoked | 22:42:47 | 48.6 min | window 120 |

The watcher exited at 22:42:13 after seeing the cleanup marker and a non-ACTIVE project. No
deadline was reached and no emergency step was needed.

### 9.2 Cases

| # | Result | Observed |
|---|---|---|
| 1 read | pass | 100 000 rows, 1.2 s |
| 2 write | pass | object listed by the owner |
| 3 catalog creation | pass | attach and create |
| 4 commit | pass | 20 000 rows, snapshot 3 |
| 5 read after commit | pass | 20 000 rows |
| 6 expiry during read | **pass** (supplement) | statement started 30 s before exp; failed with HTTP 401 once Cloud Storage rejected the token. In the main run the read finished inside the acceptance window (below) |
| 7 expiry during write | pass | 401 part-way through 300 files; 284 requests accepted, 17 refused; retry after renewal exact |
| 8 expiry during commit | pass | 401 on a data file; snapshots 4 → 4 (no commit) |
| 9 renewal | pass | new token, same connection |
| 10 secret update on the same connection | pass | `CREATE OR REPLACE SECRET`, no reconnect |
| 11 new connection | pass | 50 000 rows (main run) |
| 12 catalog integrity | pass | snapshots 4 → 4 after failure, → 5 after retry; 31 000 rows, all distinct |
| 13 persisted objects | pass | 301 catalog files, all present with their sizes |
| 14 idempotent retry | pass | rows exactly once (31 000 / 31 000) |
| 15 concurrency | pass | 2 writers + 1 reader |
| 16 interrupted multipart | pass (supplement) | writer killed after 35 s: 1 incomplete upload with 12 parts, no object. In the main run the expiring upload completed inside the acceptance window |
| 17 orphan identification | pass, with a finding | 288 DuckLake orphan files (dry run); incomplete uploads listed by prefix. **Finding:** cleanup found **48** incomplete uploads that the failed write (36) and the failed commit (12) had left. DuckDB starts a multipart upload even for small files and does not abort it when the statement fails. Case 17 had searched only the multipart prefix |
| 18 safe removal | pass (supplement), with a finding | `ducklake_delete_orphaned_files` **fails on GCS** with HTTP 400 (its bulk-delete POST is not supported). The 288 orphans were removed one object at a time through the JSON API (288 × 204); none left, and the table was intact. Incomplete upload aborted (204); the completed object was untouched |
| 19 cache-served read | recorded | after rejection DuckDB still contacted storage and got 401; no read was served from cache. A cache success is never counted as authentication |
| 20 read that must reach storage | **pass** (supplement) | 401 for the same file and for an unread file. In the main run (expiry + 15 s) it succeeded: acceptance window |
| 21 no credentials in logs | pass for outputs, **finding** | no token value in client outputs, error messages, the gcloud journal or the evidence. **DuckDB 1.5.6 HTTP logging (`enable_logging('HTTP')`) writes the `Authorization: Bearer` header in clear.** The local debug logs were mode 600, summarized without tokens (`http-log-summary.json`) and deleted. HTTP logging must never be enabled in campaigns |
| 22 negatives | pass | reader: read OK, write 403; identity without a role: 403; invalid token: 401; **revocation:** the OAuth revoke endpoint returned 400 for an impersonated service-account token, which kept working |

### 9.3 Real expiry and renewal behaviour

- **Exact acceptance (supplement, `exp` from tokeninfo).** Requests were accepted up to exp + 20.6 s
  and refused (401 "Invalid Credentials") from exp + 25.9 s.
- **Main run, against nominal expiry.** The issue time is used as the bound. The first 401 came at
  about +29 s (write) and +63 s (commit), and a read token was still accepted at about +80 s. The
  acceptance after expiry varies, from tens of seconds to more than a minute. It is measured here
  and not documented.
- **Expired versus invalid.** Cloud Storage returns the same 401 "Invalid Credentials" for both. The
  client must track `exp` itself (tokeninfo or the issue response) to tell them apart. Revoked
  could not be produced: impersonated access tokens are not revocable this way and stay valid
  until expiry. Deleting or disabling the service account, or removing its role, is the way to cut
  access.
- **Renewal.** `CREATE OR REPLACE SECRET` on the same connection works between statements. A
  statement that outlives its token fails. The retry is exact, both for the DuckLake commit and for
  the partitioned write.

Design consequences (inputs to the pdr-step wrapper, not changes to upstream):

1. Renew when the remaining life is below the longest statement plus a margin. Never rely on the
   acceptance window.
2. After a failed statement, abort the run's incomplete uploads by prefix and initiation time,
   and remove DuckLake orphans one object at a time. The upstream function cannot do it on GCS.
3. Keep DuckDB HTTP logging off.
4. Keep the bucket lifecycle `AbortIncompleteMultipartUpload` (1 day) as the backstop.

### 9.4 Attempts and resources

Two earlier attempts stopped before any case ran:

1. The token-creator grant had not propagated yet, about 1 minute after it was set. The runner now
   waits for it.
2. DuckDB 1.5.6 rejected the deprecated `http_logging_output` setting. The client now uses
   `enable_logging`. The reader grant had also not propagated yet.

Resources created:

- 1 project, 1 billing link and 5 APIs;
- 1 bucket;
- 3 service accounts (no user-managed keys; inventory checked) and 2 custom roles;
- 2 bucket bindings and 3 impersonation grants;
- 1 budget.

All of them were deleted. The project is DELETE_REQUESTED with billing disabled, and was
recoverable for about 30 days [D]. It was not restored.

### 9.5 Cost

Pending: read-only billing data at least 24 h after deletion (A-09 §4 rule), never recorded as zero.
The estimate stays below USD 0.10 [E]. The traffic was about 300 MB of uploads (free ingress) and
a similar volume of reads.
