# 28. S-01 authenticated: DuckDB/DuckLake against real Cloud Storage (A-09 §5)

Status: 2026-12-11. Plan and tooling ready (`tools/s01/`). Execution needs the owner's login to the
isolated gcloud configuration; results go to §9 and `docs/evidence/v0.3.0/s01/`. Authorization:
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

## 9. Results

Pending execution.
