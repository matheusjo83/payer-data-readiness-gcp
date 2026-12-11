# 23. Lease security review: deletion, fencing and alternatives (threat T-18)

Status: analysis, 2026-12-11 (owner's second approval brief §2). Offline only: every statement
about GCP behaviour is from official documentation or public discovery documents [D], or a
hypothesis [H]; nothing was run on GCP.

## 1. The finding

Replacing a Cloud Storage object requires `storage.objects.delete` as well as
`storage.objects.create` [D: Cloud Storage IAM permissions]. Every identity that renews, takes over
or releases the lease therefore can delete it. Versioning and soft delete keep the deleted content
(**recovery**), but they do not prevent deletion and do not by themselves guarantee exclusivity.
This is a real difference from AWS, where an explicit deny on `s3:DeleteObject` makes the lease
undeletable.

## 2. What changed in the lease (v0.2.0 review)

Two defects were found while writing the scenario tests, and fixed:

1. **Deletion was a bypass.** With the object absent, `acquire` created a fresh lease at
   generation 1: whoever deleted the lease could take over at once, and the counter restarted.
   Now, when the object is absent, the lease reads the newest **noncurrent version** (the state
   bucket is versioned): a deleted record is judged exactly like a live one (a live holder still
   blocks; expiry plus proof of inactivity is still required), numbering continues from it, and
   its pending intent is handed over as `previous_intent`. If the history cannot be read,
   acquisition **fails closed** (`LeaseMissing`).
2. **A restored old version could be adopted.** The recovery path for an ambiguous write (the
   write landed, the response was lost) adopted any current record naming the same owner and
   generation. A restored old version matches that description. Now only the exact content of the
   ambiguous write is adopted.

Takeover now also hands over the previous holder's pending intent, so the successor reconciles an
operation that may still be in flight before issuing its own.

## 3. Scenarios (tests in `tests/test_lease.py`, class `DeletionThreatTest`, level simulation)

| # | Scenario | Behaviour now | Residual |
|---|---|---|---|
| 1 | Legitimate holder deletes the lease by accident | it detects the deletion at its next conditional write and stops; nobody can take over while its record is unexpired | the holder loses its lease (fail-closed) |
| 2 | Compromised identity deletes the lease | not a takeover: the deleted record still blocks; nothing is recreated | that identity can still **overwrite** the record (it has create), e.g. mark it released: inherent to any store it can write |
| 3 | Another agent acquires a new lease | only with expiry **and** proof of inactivity of the deleted record's holder; generation continues | — |
| 4 | Previous holder continues an operation already started | cannot be stopped by the lease; the successor receives `previous_intent` and must reconcile it first | the call in flight lands |
| 5 | Previous holder renews or releases a replaced lease | refused (generation precondition), `LeaseLost` | — |
| 6 | Lease restored from versioning or soft delete | the restore is a new object generation: **both** the current and the old holder lose their handles (fail-closed); numbering continues from the newest noncurrent version | an operator restore stops work until a new acquisition |
| 7 | Cleanup and deploy race | one wins the conditional create (`ifGenerationMatch=0`) | — |
| 8 | Old process resumes after expiry or replacement | refused at its next write and at `adopt` | its already-issued calls (row 4) |
| 9 | Deletion between the generation check (intent) and the destructive call | **not prevented**: the call goes out; it is recorded as the deleted record's intent and handed to the successor | window bounded by `safety_s`, not zero |

The check immediately before an operation narrows the race; it does **not** eliminate it. No
claim of zero-window exclusivity is made.

## 4. Which GCP delete APIs accept a precondition

From the public discovery documents (revisions of 2026-11/12, read anonymously):

| API (method) | Precondition on delete | Usable as |
|---|---|---|
| Cloud Storage `objects.delete`, `objects.insert` | `ifGenerationMatch`, `ifMetagenerationMatch` [D] | true fencing for objects this project writes (lease, registry) |
| Cloud Storage `buckets.delete` | `ifMetagenerationMatch` [D] | "delete the bucket version I assessed" |
| Cloud Run v2 `services.delete`, `jobs.delete`, `executions.delete`, `revisions.delete` | `etag` (+ `validateOnly`) [D] | delete only the resource version the cleanup assessed (stale-plan protection), not a lease fence |
| Secret Manager `secrets.delete` | `etag` [D] | same as Cloud Run |
| Cloud SQL Admin `instances.delete`, `backupRuns.delete` | none [D] | no precondition: intent + reconciliation only |
| Compute Engine `instances/disks/networks/subnetworks/addresses/firewalls.delete` | `requestId` only (idempotency, not a precondition) [D] | retry safety only |
| Workflows `workflows.delete`, Cloud Scheduler `jobs.delete`, Service Networking `deleteConnection` | none [D] | intent + reconciliation only |
| Firestore `documents.delete`, `documents.patch` | `currentDocument.exists`, `currentDocument.updateTime` [D] | true fencing (alternative store, §5) |

No GCP resource API accepts a token from *our* lease. Where an `etag` exists, the cleanup adapter
(v0.4.0, item 0.4-02) should send the etag read during assessment, so a resource modified since
the plan is not deleted blindly (recorded in the backlog).

## 5. Alternatives to the GCS lease

| Criterion | GCS object (current) | Firestore document, transactions or `updateTime` preconditions | GCS + a lease-broker service (only the broker can write) |
|---|---|---|---|
| Exclusivity | conditional create/overwrite by generation [D] | preconditions per write; server-library transactions [D] | as GCS, inside the broker |
| Deletion resistance | **none for holders** (overwrite needs delete) | holders can be granted `datastore.entities.update` and `create` **without** `datastore.entities.delete` [D: Firestore IAM, "commit update … with exists precondition set to true → datastore.entities.update"; "delete → datastore.entities.delete"] | holders lose direct write; the broker still has delete |
| Permission scope | object-name prefix IAM conditions [H, G-08] | IAM is per project/database, not per document; a dedicated named database for leases [H: condition support to verify]; Security Rules do not apply to service accounts | broker identity only |
| Complexity | implemented, 41 lease tests | new store adapter, Firestore API enabled in the control project, a database to create, audit and clean | a new service, its identity, availability becomes a dependency |
| Cost | negligible (a few thousand operations per campaign) [E] | negligible at this volume [H: Firestore prices not yet snapshotted; never assume a free tier] | a Cloud Run service or function, plus GCS |
| Recovery | versioning + soft delete; history read on absence | point-in-time recovery is a separate feature [H] | as GCS |
| Additional dependencies | none (state bucket exists) | Firestore API, database, location choice | broker code and deployment |
| Budget compatibility | yes | yes [H] | yes, small |

**Assessment.** The GCS lease, as revised, is fail-closed under deletion and restores, and its
remaining exposure is an identity that already holds lease write access overwriting the record:
the same exposure any store would have for an identity allowed to update. Firestore removes the
*deletion* path specifically, because update and delete are separate permissions there; it does
not remove the overwrite path. The broker moves the problem rather than removing it.

**Recommendation** (ADR 0013, proposed): keep the GCS lease for v0.3.0–v0.6.0; add a
Firestore lease adapter behind the same `Store` protocol as an offline spike (S-04), and decide at
G-08 with a minimal authenticated test of both, before C1. No automatic replacement.

## 6. GCS history review (third brief §3.3)

| Aspect | State | Finding / control |
|---|---|---|
| Versioning | on for the state bucket (bootstrap test) | every overwrite and delete leaves a noncurrent generation |
| Lifecycle | noncurrent versions deleted after 30 days **and** only with ≥ 20 newer versions (conditions are ANDed [D: lifecycle conditions]) | the last versions of a deleted lease survive the purge; renewals every few minutes create 20 versions in about 1–2 h, so a lease's history is bounded by age, not count |
| Soft delete | 7 days (604 800 s, minimum allowed; test) | deletions, including lifecycle deletions [H], stay restorable and listable for 7 days; holders cannot shorten it (needs `storage.buckets.update`, not granted) |
| **History manipulation (new finding)** | a holder has `storage.objects.delete`, which also deletes **noncurrent generations** | before this review, a holder could delete the live object *and* every noncurrent version: the versions listing was then empty and the lease was re-created at generation 1 without proof (the T-18 bypass again, one step later). **Fixed:** `GCSStore.previous` also reads the soft-deleted listing and takes the highest generation of both; tests `test_purged_history_is_read_from_soft_delete`, `test_unreadable_soft_delete_listing_fails_closed` (both fail without the fix) |
| Residual | after 7 days in soft delete, a purged history is gone | campaigns last hours; the watchdog's age cap acts without the lease (doc 11); a purge is visible in Cloud Audit Logs (data-access logs for GCS must be enabled to see it [H: cost]) |
| Restoring an old version | becomes a new generation with old content | holders lose the lease; numbering continues from the history's maximum (test_6) |
| History unavailable | either listing fails, or an earlier version is unreadable/foreign | `LeaseMissing`: no creation (fail closed) |
| Cost of retention | lease objects ≈ 2 KiB; ~1 000 versions per campaign [E] | < USD 0.001 storage; operations counted in the cost model |

## 7. Scenario matrix, both stores (third brief §3.1)

Level: simulation (fakes of the documented API behaviour). "Protocol" = the store-independent
suite of `tests/test_lease.py` (classes `AcquisitionTest`, `HolderTest`, `ConcurrencyTest`,
`GCSSpecificTest`), which runs unchanged over both stores.

| Scenario | GCS (reference) | Firestore (experimental) |
|---|---|---|
| Concurrent acquisition | protocol `test_simultaneous_acquisition_has_exactly_one_winner` | protocol + `test_concurrent_creation_has_one_winner` |
| Renewal | protocol `test_heartbeat_extends_expiry_on_the_current_version`, heartbeat thread | protocol |
| Expiry | protocol `test_expiry_alone_never_authorizes_a_takeover` | protocol |
| Release | protocol `test_release_only_by_the_owner_and_never_a_delete` | protocol |
| Abandoned process | protocol `test_takeover_with_external_proof_or_runtime_bound` | protocol |
| Old process resumes | protocol `test_stale_process_resuming_cannot_write`; `test_8` | protocol |
| Accidental deletion | `test_1`, `test_1b` (detected, judged from history) | prevented by IAM only; `test_residual_if_iam_lets_a_holder_delete…` shows the failure if IAM is wrong |
| Malicious deletion | `test_2`; history purge: §6 tests | as above |
| Improper overwrite | detected at the holder's next write (protocol `test_ownership_loss_stops_every_write`) | `test_overwrite_by_a_writer_is_still_possible_and_detected` |
| Restoring an old state | `test_6` (numbering continues) | **residual:** `test_residual_rollback…` — generation numbers can repeat; fencing must add `updateTime` |
| Tampered record | protocol `test_corrupt_or_foreign_object_is_never_overwritten` | protocol |
| Communication failures, timeouts | protocol `test_gcs_unavailable…`, `test_gcs_read_outage…` | protocol (faults injected at the transport) |
| Ambiguous responses, retries | protocol `test_ambiguous_write…`, `test_ambiguous_create…` | protocol |
| Loss of connectivity | protocol (unavailable → lost after the safety deadline) | protocol |
| Deploy and cleanup simultaneous | protocol `test_cleanup_and_deploy_exclude_each_other`; `test_7` | protocol |
| External operations already started | `test_4`, `test_4b` (intent handed over); **not fenced** by the target APIs (§4) | same: neither store fences another API |
| Race between validation and destructive call | `test_9`: not prevented, made visible | same; a Firestore transaction cannot include a Cloud SQL or Compute call |
| Recovery after interruption | protocol `test_abrupt_interruption_then_recovery` | protocol |
| Lease store unavailable | protocol; history unreadable → `LeaseMissing` | protocol |

## 8. Security guarantees compared (third brief §3.2)

| Guarantee | GCS | Firestore |
|---|---|---|
| Read / write / delete separation | write implies delete (T-18) | separable: create + update + get without delete [D] |
| Least privilege | object-name prefix conditions [H] | per database; a dedicated database [H: IAM conditions on database name] |
| Project isolation | bucket in the control project | database in the control project |
| Deletion resistance | detection + fail-closed from history (7-day bound) | prevention by IAM |
| Overwrite resistance | none for writers; detected | none for writers; detected |
| Concurrency control | generation preconditions [D] | `exists` / `updateTime` preconditions [D] |
| Fencing token | lease generation, monotonic thanks to history | lease generation **can repeat after a rollback**; use (generation, updateTime) |
| Fail-closed | yes (no history evidence → no creation) | relies on IAM; no history to consult |
| Reconciliation, intent | intents in the record, handed over | same code |
| Audit | Cloud Audit Logs (data access logs needed for object reads/writes [H]) | Cloud Audit Logs data-access for Firestore [H] |
| Recovery | versions + soft delete | point-in-time recovery if enabled (separate feature, cost) [H] |
| External dependencies | state bucket only (exists) | Firestore API, a database, its location |
| Operating cost | negligible [E] | negligible [H: prices not snapshotted] |

Neither store guarantees exclusivity over operations in other GCP APIs; neither turns the
last-moment check into a race-free operation. The choice stays open (ADR 0013, proposed) until the
G-08 spike (doc 24).

## 9. T-18 revisited: absent history is not evidence of a first acquisition (fourth brief §4.1)

| Threat | Behaviour now | Evidence level |
|---|---|---|
| Live object deleted | judged from the newest earlier version | mock (`test_1`, `test_2`) |
| Noncurrent versions deleted | soft-deleted versions read too | mock (§6 tests) |
| Whole accessible history gone (purge + 7-day soft delete expired) | **genesis marker** `lease-genesis/<id>.json` exists → `LeaseMissing`; recreation refused | mock (`test_10`) |
| Crash between marker and first lease | the same holder (same owner id) continues; anyone else is refused | mock (`test_10b`) |
| Marker unreadable, corrupt or foreign | refused (fail closed) | mock (`test_10c`) |
| History or marker store unavailable | refused | mock |
| Old version restored | numbering continues; holders lose the lease | mock (`test_6`) |
| Recreation after a long absence | same as "history gone": the marker refuses it | mock |
| Lifecycle policy changed to purge faster, soft delete shortened | needs `storage.buckets.update`, held by no lease writer | IAM model (static) + [H] until G-08 |
| Permissions changed to let writers delete markers | needs `setIamPolicy` on the bucket, held by no lease writer; if it happens, the marker can be deleted and the protection is gone (shown for Firestore: `test_residual_if_iam_lets…`) | mock + IAM model |
| Compromised writer identity | can overwrite the live lease (detected), delete live/noncurrent versions (recovered from history), **cannot** delete the marker | IAM model expectations (`lease-genesis/` deny delete) + [H] |
| Old process still running | stops at its next write (generation precondition) | mock |

Design: the marker uses the existing `put`/`get` protocol (create-only write, `ifGenerationMatch=0`),
no new service. Writers get a separate custom role `pdrLeaseGenesisCreator` (create + get, **no
delete**) on the prefix `lease-genesis/`; creating an absent object needs no delete permission [D].
Recovery when the marker refuses: the break-glass procedure (doc 11), never automatic. Soft delete
is recovery, not exclusivity; the marker is detection of loss, not prevention of deletion of the
lease itself.

## 10. Firestore fencing (fourth brief §4.2)

`Lease.fence()` returns (lease generation, store token): on Firestore the token is `updateTime`,
strictly increasing per document [D]. The generation alone can repeat after a write-back of an old
body; the pair cannot.

| Behaviour | Status |
|---|---|
| Generation repeats after a rollback; the pair stays unique and ordered | mock (`test_fence_pair_never_repeats_after_a_rollback`) |
| Restoring old values, improper overwrite | mock: holders lose the lease |
| Concurrent update: one wins, the other gets a failed precondition | mock (`test_concurrent_updates…`, protocol threads) |
| Timeout, ambiguous response, automatic retry, connectivity loss | mock (protocol suite through the Firestore harness) |
| Old process resumes | mock (protocol) |
| IAM wrongly granting delete | mock: marker refuses a plain recreation; deleting the marker too removes the protection |
| Delete without permission | mock (`403`) |
| Interrupted transaction | not applicable: the store uses single preconditioned writes, not multi-document transactions |
| Real status codes of failed preconditions; real IAM denial; `updateTime` monotonicity under load | **hypothesis** until G-08 |
| Protection of operations in other GCP APIs | **none**: neither store fences Cloud SQL, Compute or Cloud Run calls |
| Owner identity and operation id in intents | intents carry owner, run and operation; handed to the successor (shared code) |
