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
| 12 | Holder deletes the genesis marker; lease recreation after a full history loss (doc 23 §9) | delete **403**; recreation refused (`LeaseMissing`) |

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
  official page, location confirmed (§8.2). Estimate, not a limit; no free tier assumed. Prerequisites and
  the failure case: §8.8 (envelope USD 1.67).

## 7. Cleanup (order) and evidence

Cleanup: revoke impersonation grants → delete SAs → delete custom roles (recoverable 7 d [D]) →
delete Firestore database → delete the bucket (objects, then bucket; soft-deleted data remains
billable 7 d) → revert audit log config → disable the Firestore API if unused → inventory check of
the control project → ledger entry with the real cost after billing data arrives (≥ 24 h).

Evidence (sanitized, `docs/evidence/<version>/g08/`): request/response status per case, IAM
policy snapshots, audit log excerpts, latency table, cost from the billing export or console,
cleanup inventory.

## 8. Revision for the fourth brief (§3): plan to request G-08 — **still not authorized**

A-07 approves this plan technically as a basis. Nothing below is executed until the owner records
each human authorization in §8.15. Evidence classes: [D] documentation read 2026-12-11 (pages and
hashes in `docs/evidence/v0.3.0/price-snapshots/` and the work log), [E] estimate, [H] hypothesis,
[P] pending.

### 8.1 Exact sequence of prior gates

| # | Gate | What it covers for this spike | Status |
|---|---|---|---|
| 1 | G-01..G-03 | architecture, region us-central1, budget lines | approved (planning) |
| 2 | **G-04 (spike scope)** | create **one dedicated spike project** `pdr-g08-<suffix>` (option A, §8.2) and link the billing account; budget with alerts | pending |
| 3 | **G-08 (spike scope)** | the spike's own IAM objects (two SAs, two custom roles, impersonation grants), APIs, bucket, Firestore database, audit log configuration, execution of §4 | pending |
| 4 | G-05, G-06, G-07, G-09, G-10 | **not needed**: no bootstrap root, no remote state, no WIF, no Terraform against GCP (§8.6) | n/a |
| 5 | Ledger reconciliation | real cost from the billing console ≥ 24 h after the end | after |

The G-08 gate for the project's real IAM policy (`infra/iam/policy.json` through the guardrails
root) stays separate and later: it needs G-05/G-09/G-10.

### 8.2 Where: dedicated project (recommended) or the future campaign project

| | A. Dedicated spike project, deleted at the end (**recommended**) | B. Future campaign project, before its first campaign |
|---|---|---|
| Isolation | total: nothing else lives there | shared with later campaigns |
| Cleanup | per-resource cleanup, then project deletion as a backstop | per-resource only |
| Firestore implications | none left behind | a named database leaves no location binding; ID reusable after ≈ 5 min [D]; the Firestore API stays enabled or must be disabled |
| Cost | none for the project itself [P: no SKU found] | same |
| Drawback | soft-deleted projects count against the account's project quota for 30 days [D]; the owner must confirm the quota allows control + campaign + spike | IAM role IDs and SA names of the spike must differ from the campaign's (deleted custom role IDs are not reusable for a period [P]) |

Firestore facts that decide the database settings [D]: the location cannot be changed after
creation; the `(default)` database's location depends on the project's default resource location,
so the spike uses a **named** database (`pdr-g08-leases`), which also has **no free quota**
(nothing free is assumed anyway); delete protection is off by default and stays off; a deleted
database ID can be reused after about 5 minutes. Location us-central1 is a Firestore regional
location and its prices are confirmed on the pricing page (`firestore_pricing_location.txt`).

### 8.3 Minimal bootstrap resources

Spike project; billing link; budget (USD 2, alerts at 50/90/100 %, email to the owner); APIs in
§8.5; bucket and database of §2; two service accounts; two custom roles; impersonation grants on
each SA; Data Access audit logs for Storage and Firestore in the spike project only. No VPC, no
VM, no Cloud Run, no Scheduler, no Artifact Registry, no state bucket, no WIF.

### 8.4 Identities and expected effective permissions

| Identity | Holds | Expected effective permissions |
|---|---|---|
| Owner's user account (human) | project Owner of the **spike project only** (creator) | creates and deletes everything; never used by code paths under test except to create/clean |
| `pdr-g08-holder` (no key) | custom `pdrG08Holder` on the bucket (condition: `leases/`), custom `pdrG08Genesis` (condition: `lease-genesis/`), and on the database (condition: database name) | GCS: objects create/get/list/delete under `leases/`, **create/get only** under `lease-genesis/` (doc 23 §9), soft-deleted listing; Firestore: entities create/update/get, **no delete**; nothing on IAM, buckets or databases |
| `pdr-g08-auditor` (no key) | custom `pdrG08Auditor` | objects get/list (incl. soft-deleted), entities get/list |
| Owner → SAs | `roles/iam.serviceAccountTokenCreator` on each SA resource only | short-lived tokens (1 h max) |

### 8.5 APIs

`storage.googleapis.com`, `firestore.googleapis.com`, `iam.googleapis.com`,
`iamcredentials.googleapis.com`, `logging.googleapis.com` (reading the audit entries),
`cloudbilling.googleapis.com` and `billingbudgets.googleapis.com` only if the budget is created
by CLI (the console does not need them enabled in the spike project [H]).

### 8.6 Manual configuration (owner, console or gcloud, recorded command by command)

Everything in this spike is created by reviewed `gcloud` commands from the owner's session
(script to be written offline and reviewed before G-08; dry-run printout first). No Terraform:
a Terraform root would bring state and G-09/G-10 for no benefit in a 2-hour throwaway project.

### 8.7 Billing dependencies

A billing account in good standing linked to the spike project (named Firestore databases require
billing [D]). Budget alerts are notifications, not caps [D, doc 06]. Billing data arrives with
delay; the real cost is read ≥ 24 h later.

### 8.8 Full cost including the bootstrap

| Item | USD (with 30 % contingency) | Class |
|---|---:|---|
| Spike operations, storage, logs (`g08_lease_spike`) | 0.65 | [E] |
| IAM (SAs, roles, grants, token generation) | 0.00 | [D] "All use of IAM API is free of charge" |
| Project, billing link, budget, API enablement | 0.00 expected | [P]: no SKU found; not assumed free in the envelope below |
| **Planned total** | **0.65** | [E] |
| Failure case: cleanup fails, everything stays 30 days, 1 GiB of logs (`g08_lease_spike_failure`) | 1.17 | [E] |
| Envelope requested for G-08 (failure case + USD 0.50 for the [P] items) | **1.67** | against the USD 7.00 spikes line (bootstrap line USD 3 untouched) |

### 8.9 Time limit

2 h from the first resource created to the start of cleanup; cleanup itself ≤ 30 min; hard stop
at 2 h 30 min with the cleanup script, whatever the case progress.

### 8.10 Cleanup procedure (independent of the spike code)

Revoke impersonation grants → delete SAs → delete custom roles → delete the Firestore database →
delete objects then bucket → revert Data Access logs → disable APIs → (option A) shut down the
project. The cleanup script takes only the project id; it does not depend on any state written
by the spike.

### 8.11 Shutdown verification

Inventory after cleanup with the owner's account: `gcloud storage buckets list`,
`gcloud firestore databases list`, `gcloud iam service-accounts list`,
`gcloud iam roles list --project`, `gcloud services list --enabled`, project state
(`DELETE_REQUESTED` for option A). Evidence: sanitized command outputs (no project number, no SA
e-mail in public files).

### 8.12 Residual risks

Soft-deleted GCS data billed up to 7 days [E: < USD 0.01]; audit log entries retained by the
default bucket (retention priced in `g08_lease_spike`); project quota slot held 30 days (option A);
an interrupted cleanup leaves resources until the next manual run (bounded by the failure case).

### 8.13 Success criteria

All §4 cases executed with recorded status codes; every §5 criterion decided with evidence; the
inventory of §8.11 empty; spend ≤ USD 1.67 in the billing console.

### 8.14 Interruption criteria

Any permission granted beyond §8.4; any 2xx where a denial is expected that is not explained in
5 minutes; budget alert at 50 %; any resource outside the spike project touched; 2 h reached;
any credential material written to disk (key file, HMAC).

### 8.15 Human authorizations needed (each recorded in doc 05 before acting)

1. G-04 (spike scope): create the spike project and link billing (owner, console).
2. G-08 (spike scope): run the reviewed `gcloud` script and the §4 cases, with the envelope USD 1.67.
3. Authorization to delete the spike project at the end (option A).
4. Publication of the sanitized evidence.
