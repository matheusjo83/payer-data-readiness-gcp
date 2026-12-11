# ADR 0013: Lease store — GCS kept, Firestore evaluated

Status: proposed, 2026-12-11 (owner's second approval brief §2); kept proposed by A-06 (third brief §3) and A-07 (fourth brief §4). Decision after the G-08 spike (plan: doc 24) produces real evidence, before C1.

## Context

The lease (ADR 0008, doc 10 §3) uses GCS generation preconditions. On GCS every lease writer must
hold `storage.objects.delete` (overwrite requires it), so the lease cannot be made undeletable as
on AWS (threat T-18). Doc 23 analyses nine deletion scenarios, the preconditions offered by GCP
delete APIs, and three stores.

## Decision (proposed)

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
| Authenticated spike results | pending | pending | G-08 |

## Consequences

- GCS: no new service; deletion is detected and recoverable, not prevented.
- Firestore, if chosen: one more API and database in the control project to audit and to remove at
  the definitive shutdown (backlog 0.8-08); prices to snapshot first; deletion prevented by IAM for
  holders; overwrite by a holder identity still possible.
- Either way, a destructive call already issued cannot be fenced by GCP resource APIs (doc 23 §4);
  intent recording and reconciliation remain required.
