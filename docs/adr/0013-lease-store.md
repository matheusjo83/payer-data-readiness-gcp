# ADR 0013: Lease store — hybrid: Firestore lease, GCS genesis records

Status: **accepted as architectural direction** by the owner, 2026-12-11 (A-09, sixth brief §2),
conditional on the controls below being implemented and validated. History: proposed 2026-12-11;
kept proposed by A-06, A-07, A-08; G-08 spike run 2026-12-11 (doc 24 §10). **Implementation:
offline, simulation level (doc 26); authenticated validation of the hybrid design pending and not
authorized.** Approval of the direction is not validation of the implementation.

## Decision (owner, A-09)

- Firestore (named database, control project) holds the live lease; fencing by the pair
  (lease generation, `updateTime`); every write conditional; holder identities without delete.
- Cloud Storage holds the protected genesis records: create-only, readable, never overwritten or
  deleted by holders (dedicated bucket, doc 26 §1).
- Fail closed on every inconsistency; independent, auditable administrative recovery.
- No Firestore transactions in this implementation; no permission added for `beginTransaction`.
- The GCS-only lease is kept as experimental reference and comparison evidence, not as a second
  productive implementation (its IAM grants were removed from the productive model).

## Context

The lease (ADR 0008, doc 10 §3) uses GCS generation preconditions. On GCS every lease writer must
hold `storage.objects.delete` (overwrite requires it), so the lease cannot be made undeletable as
on AWS (threat T-18). Doc 23 analyses nine deletion scenarios, the preconditions offered by GCP
delete APIs, and three stores.

## Original proposal (superseded by the owner decision above)

1. Keep the GCS lease, revised to fail closed: an absent object is judged from its newest
   noncurrent version; numbering continues; pending intents are handed over; unreadable history
   refuses acquisition; restored versions are never adopted.
2. Add a Firestore implementation of the `Store` protocol as offline spike S-04 (create with
   `currentDocument.exists=false`, update with `currentDocument.updateTime`), with holders granted
   create, update and get but **not** `datastore.entities.delete`.
3. Decide between the two at G-08 with a minimal authenticated test of both (conditional writes,
   denied delete), before C1.

## Spike S-04 result (offline, v0.3.0)

`lifecycle/pdr_lifecycle/lease_firestore.py` implements the `Store` protocol over the Firestore
REST API (request shapes from the public discovery document). The unchanged protocol suite of
`tests/test_lease.py` (acquisition, holder, concurrency, exclusion: 22 tests) runs over a fake of
the documented preconditions, plus 8 Firestore-specific tests: every write is conditional, no
DELETE is ever issued, a holder's delete is denied in the model, an overwrite by a holder identity
is still detected as a lost lease. Level: simulation. Not shown: the real status codes of failed
preconditions [H] and the real IAM denial of delete (G-08).

## Third-brief review (offline)

- GCS history manipulation found and fixed: a holder can delete noncurrent generations too; the
  store now also reads soft-deleted versions and fails closed without them (doc 23 §6).
- Firestore residuals shown by tests: generation numbers can repeat after a write-back of an old
  body (fencing must add `updateTime`); deletion resistance is IAM only.
- Scenario matrix and guarantees compared: doc 23 §7–§8. Spike plan and estimate (USD 0.65):
  doc 24.

## Fourth-brief review (offline): criteria table (§4.3)

Both implementations and the shared suite are kept. Scores are not counts of passing tests: each
cell says what decides it and at which level it is known (mock, inspection, documentation,
hypothesis). No choice is made before the G-08 spike.

| Criterion | GCS (generation preconditions) | Firestore (updateTime preconditions) | Known at |
|---|---|---|---|
| Exclusivity | conditional create/replace; one winner (8 threads) | same | mock; real G-08 |
| Deletion resistance | none by IAM (overwrite needs delete); compensated: history + soft delete + **genesis marker** (refuses recreation after full history loss) | holder has no delete: denied by IAM; marker also present | mock + IAM model; real G-08 |
| Overwrite resistance | holders can overwrite (detected: generation precondition, they lose the lease) | same | mock |
| Fencing | object generation strictly increasing; lease generation continues after restore | lease generation can repeat after a write-back; pair (generation, updateTime) unique and ordered | mock (`fence()`); real G-08 |
| Least privilege | custom role with create/get/list/delete on `leases/` + create/get on `lease-genesis/` | entities create/update/get; no delete | IAM model; real G-08 |
| Project isolation | state bucket in the control project | database in the control project (or spike project) | design |
| Fail-closed | unreadable history, unreadable marker → refuse | unreadable marker → refuse; no history to read | mock |
| Recovery | soft delete restore (7 d), break-glass (doc 11) | PITR not enabled (cost); break-glass | design |
| Audit | Data Access logs for objects | Data Access logs for documents | G-08 case 10 |
| Operational complexity | one service already needed (state bucket) | one more service, database lifecycle, location immutable | documentation |
| Dependencies | none added | Firestore API in the control project | documentation |
| Cost | class A/B operations (G-08 estimate) | document operations (confirmed prices, us-central1) | estimate |
| Authenticated spike results | **measured, G-08 (below)** | **measured, G-08 (below)** | G-08 2026-12-11 |

## G-08 results (authenticated, 2026-12-11, A-08; evidence `docs/evidence/v0.3.0/g08/`)

Class **A** (real API, temporary spike project, synthetic data). 35 case results, 597 API calls.

| Criterion | GCS (measured) | Firestore (measured) |
|---|---|---|
| Exclusivity | 8 concurrent acquirers × 3 rounds: 1 winner, 7 `LeaseBusy`; failed preconditions **412** (stale, create-over-existing, missing object) | same outcome; **409** create-over-existing, **400 FAILED_PRECONDITION** stale `updateTime` and `updateTime` on a missing document (hypothesis said 404 for the last: contradicted, mapping still correct) |
| Holder deletes the live lease | **204 allowed**; another acquirer judged it from the noncurrent version (`LeaseBusy`); the legitimate holder's next renew → `LeaseLost` (a holder can force a peer to stop) | **403 denied**; the legitimate holder renewed normally |
| Purge of history | noncurrent deletes 204; soft-deleted objects visible as **metadata (200) but their content is unreadable (`alt=media&softDeleted=true` → 400)**: the store's history read fails, acquisition → `LeaseMissing` (fail closed, break-glass). The mock assumed readable soft-deleted content: **contradicted**; holder restore of a soft-deleted generation → 403 | n/a (no versions; delete denied) |
| Write-back of an old state | holder lost the lease (`LeaseLost`); numbering continued (3 > 2) | holder lost the lease; lease generation **repeated** (2 = 2); the (generation, `updateTime`) pair increased: the fencing pair is required and works |
| Genesis marker | holder: read 200, delete **403**, overwrite **403** | holder: read 200, delete **403**, overwrite **200** (update permission is database-wide: the marker can be rewritten, not removed) |
| Protections | soft delete, lifecycle, versioning, bucket IAM, bucket delete: **403** | database delete-protection patch and database delete: **403** |
| Least privilege | object-name conditions enforced for create/get/delete (403 outside `leases/`); **list is bucket-wide** (200 outside the prefix; testIamPermissions shows only `storage.objects.list` unconditional) | database-level condition; list denied (403 without the permission); `beginTransaction` **403** with this role (transactions would need more permissions; not granted); write to `(default)` → 404 (database absent: says nothing about the condition) |
| Ambiguous responses, old process resuming, takeover with runtime proof | all as offline (`LeaseUnavailable` then adoption of its own write; `LeaseLost` for the resumed process; `LeaseBusy` before expiry) | same |
| Audit (case 10) | every data access and denial logged with principal and status code (Data Access + Admin Activity) | same (service `datastore`/`firestore`; audit config must name `datastore.googleapis.com`) |
| Conditional-write latency (holder, from this workstation) | p50 512 ms, p95 1 300 ms (94 writes) | p50 1 277 ms, p95 1 383 ms (95 writes) |
| Cost | operations in the cents [E]; billed amount pending (BRL account) | same; named database, no free quota assumed |

## Recommendation presented to the owner (A-08 report; accepted as direction in A-09)

**Firestore, with additional controls**, over GCS:

1. It is the only store where a lease identity **cannot delete** the lease (403), so a compromised
   or faulty holder cannot stop a peer or force the break-glass path; on GCS it can (204), and a
   purge drives every later acquisition to `LeaseMissing` because soft-deleted content is not
   readable.
2. Required controls: the (generation, `updateTime`) fencing pair (implemented, now shown real);
   no transactions (none needed; keeps the role at create/update/get); the genesis marker
   overwrite residual handled either by accepting it (the lease itself cannot be deleted by
   holders, so the marker only matters after an owner-level deletion) or by keeping the marker in
   a GCS create-only prefix (403 on overwrite and delete, measured) — option to decide.
3. Costs: one more API and a named database in the control project (location immutable, removal
   at the definitive shutdown, 0.8-08); latency ≈ 1.3 s per write is acceptable for a lease
   (TTL minutes).

Alternative if the owner prefers no new service: **GCS with complementary investigation** — store
the lease fields as object **custom metadata** so a purged history can still be judged from
soft-deleted metadata (readable, 200), and accept the delete-to-stop-a-peer residual. Not tested.

## Consequences

- GCS: no new service; deletion is detected and recoverable, not prevented.
- Firestore, if chosen: one more API and database in the control project to audit and to remove at
  the definitive shutdown (backlog 0.8-08); prices to snapshot first; deletion prevented by IAM for
  holders; overwrite by a holder identity still possible.
- Either way, a destructive call already issued cannot be fenced by GCP resource APIs (doc 23 §4);
  intent recording and reconciliation remain required.
