# 24. G-08 lease spike plan: GCS versus Firestore (ADR 0013) — **for approval, not run**

Status: plan, 2026-12-11 (third brief §3.4). Nothing here is authorized: it needs gate G-08 and
a specific approval. ADR 0013 stays proposed until this spike produces real evidence.

## 1. Goal

Replace the hypotheses that decide ADR 0013 with measurements: which permissions each store
really needs, whether a lease holder can delete, purge or roll back the lease, the real status
codes of failed preconditions, and what the audit logs show.

## 2. Resources (control project only; never "My First Project"; nothing in a campaign project)

| Resource | Configuration | Lifetime |
|---|---|---|
| APIs | `storage.googleapis.com`, `firestore.googleapis.com`, `iam.googleapis.com`, `iamcredentials.googleapis.com` | enabled for the spike; Firestore API disabled after if ADR 0013 keeps GCS |
| GCS bucket `pdr-g08-lease-<suffix>` | as the state bucket module: versioning, soft delete 7 d, lifecycle (30 d **and** 20 newer), uniform access, public access prevention | deleted at the end; soft-deleted data bills 7 d (estimated) |
| Firestore database `pdr-g08-leases` | Native mode, us-central1, no PITR, delete protection off | deleted at the end |
| Service account `pdr-g08-holder` | custom roles below; **no key** | deleted at the end |
| Service account `pdr-g08-auditor` | read-only (get/list, incl. soft-deleted) | deleted at the end |
| Audit logs | Data Access logs for Cloud Storage and Firestore, spike period only | config reverted at the end |

Identity: the owner's authenticated account impersonates the two service accounts
(`roles/iam.serviceAccountTokenCreator` granted on each SA only, removed at the end). Tokens are
short-lived; no SA key, no HMAC key, no Owner/Editor for automation.

## 3. Permissions under test (custom roles)

| Role | GCS | Firestore |
|---|---|---|
| holder | `storage.objects.create`, `.get`, `.list`, `.delete` (overwrite needs it) on the lease prefix (IAM condition on object name) | `datastore.entities.create`, `.update`, `.get` — **no** `datastore.entities.delete`; `datastore.databases.getMetadata` [H: needed?] |
| auditor | `storage.objects.get`, `.list` | `datastore.entities.get`, `.list` |

## 4. Test cases (each run against both stores where it applies; 3 repetitions)

| # | Case | Pass criterion |
|---|---|---|
| 1 | Unchanged offline protocol suite through the real APIs (acquire, renew, intent, release, takeover with proof) | same outcomes as offline |
| 2 | Concurrent acquisition, 8 processes | exactly one winner per round |
| 3 | Stale precondition (`ifGenerationMatch` / `updateTime`) | refused; status code recorded (Firestore 400/409/404 [H]) |
| 4 | Holder deletes the live lease | GCS: delete succeeds, next acquisition judged from history; Firestore: **403** |
| 5 | Holder deletes every noncurrent version (purge) | GCS: deletions succeed, soft-deleted listing still shows them, acquisition fails closed or judges the history |
| 6 | Holder lists and reads soft-deleted versions | permissions recorded (needed by fail-closed) |
| 7 | Restore of an old version (GCS) / write-back of an old body (Firestore) | holders lose the lease; GCS numbering continues; Firestore repetition observed (documented residual) |
| 8 | Holder tries to shorten soft delete or change lifecycle | 403 |
| 9 | Lease identity outside the prefix / another database | 403 |
| 10 | Audit trail of cases 4–8 | each event visible with principal and time |
| 11 | Latency of conditional writes (p50, p95) | recorded, no threshold |

## 5. Objective choice criteria

1. **Deletion resistance** (cases 4, 5): Firestore must deny holder deletes; GCS must fail closed
   after a purge. A store failing its criterion is rejected.
2. **Fencing monotonicity** (case 7): GCS passes if numbering continues; Firestore passes only with
   (generation, updateTime) fencing implemented and tested.
3. **Least privilege achievable** (cases 3, 9): no role beyond the table.
4. **Audit completeness** (case 10).
5. Then: fewer services and dependencies, lower operational cost, simpler recovery.

## 6. Limits

- Maximum duration 2 h of active resources; the spike stops at the first unexpected permission or
  cost signal.
- Estimate (`cost/estimate.json`, scenario `g08_lease_spike`, 3 repetitions, 30 % contingency):
  **USD 0.65**, against the USD 7.00 spikes-and-equivalence line (margin 6.35). Largest items:
  GCS class A operations (listings count as class A) and data-access logs. Firestore prices: the
  official page's table, location [H]. Estimate, not a limit; no free tier assumed.

## 7. Cleanup (order) and evidence

Cleanup: revoke impersonation grants → delete SAs → delete custom roles (recoverable 7 d [D]) →
delete Firestore database → delete the bucket (objects, then bucket; soft-deleted data remains
billable 7 d) → revert audit log config → disable the Firestore API if unused → inventory check of
the control project → ledger entry with the real cost after billing data arrives (≥ 24 h).

Evidence (sanitized, `docs/evidence/<version>/g08/`): request/response status per case, IAM
policy snapshots, audit log excerpts, latency table, cost from the billing export or console,
cleanup inventory.
