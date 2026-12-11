# ADR 0013: Lease store — GCS kept, Firestore evaluated

Status: proposed, 2026-12-11 (owner's second approval brief §2). Decision needed before C1 (G-08).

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

## Consequences

- GCS: no new service; deletion is detected and recoverable, not prevented.
- Firestore, if chosen: one more API and database in the control project to audit and to remove at
  the definitive shutdown (backlog 0.9-07); prices to snapshot first; deletion prevented by IAM for
  holders; overwrite by a holder identity still possible.
- Either way, a destructive call already issued cannot be fenced by GCP resource APIs (doc 23 §4);
  intent recording and reconciliation remain required.
