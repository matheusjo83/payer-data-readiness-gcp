# ADR 0013: Lease store — GCS kept, Firestore evaluated

Status: proposed, 2026-12-11 (owner's second approval brief §2); kept proposed by A-06 (third brief §3). Decision after the G-08 spike (plan: doc 24) produces real evidence, before C1.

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

## Consequences

- GCS: no new service; deletion is detected and recoverable, not prevented.
- Firestore, if chosen: one more API and database in the control project to audit and to remove at
  the definitive shutdown (backlog 0.8-08); prices to snapshot first; deletion prevented by IAM for
  holders; overwrite by a holder identity still possible.
- Either way, a destructive call already issued cannot be fenced by GCP resource APIs (doc 23 §4);
  intent recording and reconciliation remain required.
