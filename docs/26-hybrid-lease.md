# 26. Hybrid lease: Firestore lease, GCS genesis records (ADR 0013, A-09)

Status: **offline implementation** (sixth brief §2–§3). Architectural direction approved by the
owner (A-09); the implementation is validated by simulation only. Code:
`lifecycle/pdr_lifecycle/lease_hybrid.py`; tests: `tests/test_lease_hybrid.py` (22); IAM model:
`infra/iam/policy.json` (G11); Terraform: bootstrap (`google_firestore_database.leases`,
`module.genesis_bucket`) and the iam module (`firestore_database` scope). The GCS-only lease
(`lease.py` `GCSStore`) stays as the experimental reference and comparison evidence (G-08); it is
no longer granted in the productive IAM model.

## 1. Components

| Part | Service | Writes | Holder may |
|---|---|---|---|
| Live lease `leases/<id>.json` | Firestore, named database `pdr-leases` (control project, us-central1, delete protection) | `currentDocument.exists=false` / `currentDocument.updateTime=<token>`; never unconditional, never DELETE | create, update, get (no delete: 403 measured, G-08 case 4) |
| Genesis marker `lease-genesis/<id>.json` (phase 1) | GCS, dedicated bucket `genesis` | `ifGenerationMatch=0` only | create, get (overwrite 403, delete 403, create-over-existing 412: measured, G-08 cases 2 and 12) |
| Genesis commit `lease-genesis/<id>.committed.json` (phase 2) | same bucket | same | same |

No transactions (`beginTransaction` needs more than create/update/get: G-08 case 3b; not added).
No listing in the acquisition path (GCS list cannot be confined to a prefix: G-08 case 9).

**Genesis record fields:** `schema` (`pdr-lease-genesis/2`), `phase`, `lease_id`, `scope` (where
the lease lives, e.g. `firestore:<project>/pdr-leases`), `lease_key`, `campaign_id`,
`init_op_id` (the initializing holder's owner id), `created_by` (kind, run id), `created_at`,
`digest` (SHA-256 of the other fields). No credential, token or personal data (tested).

**Dedicated bucket (evaluated and chosen):** the genesis records need a create-only identity; in
the state bucket that requires an object-name condition, and listing can never be conditioned.
A dedicated bucket lets every role there be unconditioned and create/get only (checker rule G11),
and keeps the state bucket's history settings separate. Cost: one more bucket with two objects of
< 1 KB per deployment; class A/B operations: 2–3 per first acquisition, 1–2 reads per
acquisition [E: below USD 0.01 per campaign; prices to snapshot before bootstrap]. Complexity:
one more bucket in bootstrap, one more IAM scope; retention 90 days unlocked (an admin deletion is
deliberate: the retention must be removed first).

## 2. Fencing (§3.3)

`fence()` = (lease generation, Firestore `updateTime`); `fence_newer(new, seen)`: higher
generation wins; at equal generation the later `updateTime` wins; a lower generation is refused
even with a later `updateTime`.

| Situation | Behaviour (simulation) | Limit |
|---|---|---|
| Generation repeated by a write-back of an old body (identity with update) | the pair still orders it (later `updateTime`); the legitimate holder's next write fails → `LeaseLost` | measured at G-08 (case 7): generation 2 = 2, pair increasing |
| Concurrent updates | one `updateTime` precondition wins, the other 400/409 → `PreconditionFailed` | measured |
| Restore of earlier values | Firestore keeps no versions; a restored body is a new write with a later `updateTime` | same as write-back |
| Overwrite by the holder identity | not prevented by IAM (update needed); detected by the owner at its next write or `verify()` | residual |
| Admin deletion | holders refuse to recreate (`LeaseMissing`); only `admin_recover` | — |
| Admin recreation | `admin_recover(min_generation)` restarts numbering above every pair consumers recorded; a later `updateTime` alone is not trusted | the operator must take `min_generation` from consumer records and audit logs |
| History loss | no history in Firestore: the genesis commit is the only proof a lease existed | — |
| Ambiguous responses | own landed write adopted (exact content only); otherwise `LeaseUnavailable` | measured at G-08 (case 1b) |
| Expiry / renewal / old process resuming | base protocol unchanged: expiry is never authorization; resumed process `LeaseLost` | measured (case 1b) |

**Verification before external calls:** `HybridLease.verify(min_remaining_s)` re-reads the
document and requires the `updateTime` this holder last wrote, its own owner id and enough
validity. The residual race is the time between `verify()` (or the intent write) and the external
API call: a paused process can still issue the call. Firestore fences nothing in Cloud SQL, Cloud
Run, GCS or any other API; those calls are protected by the intent write + `verify()` + the
cleanup's ownership checks, not by the store.

Monotonicity of `updateTime` is claimed only for successive writes of one document (server commit
times) and, for a recreated document, from the documented server-assigned timestamps [D]; it is
not claimed across databases, regions or services.

## 3. Initialization and recovery state machine (§3.2)

Inputs: lease document (absent/present), marker (absent/valid), commit (absent/valid), the asker,
the time. Unreadable stores and corrupt records never reach the table: an unreadable record is
`LeaseUnavailable` (nothing decided, nothing written), a corrupt or mismatched one
`MarkerCorrupt`/`LeaseCorrupt` (fail closed).

| State | Lease | Marker | Commit | Asker | Action |
|---|---|---|---|---|---|
| FRESH | absent | absent | absent | any | create marker → create lease → create commit |
| RESUME | absent | own | absent | the initializer (same owner id) | create lease (adopt its own landed write) → commit |
| RESUME (restart) | absent | same run and kind | absent | a restart of the initializing execution, past that execution's platform bound | as above |
| IN_PROGRESS | absent | foreign, younger than grace (300 s + 60 s skew) | absent | other | `LeaseBusy` |
| INCOMPLETE | absent | foreign, older than grace | absent | other | `LeaseMissing` → admin |
| LOST | absent | valid | present | any | `LeaseMissing` → admin (never recreated by a holder) |
| LOST | absent | absent | present | any | `LeaseMissing` (impossible by this code) |
| READY | present | valid | any | any | normal protocol; commit written if missing |
| LEASE_WITHOUT_MARKER | present | absent | — | any acquirer | `LeaseCorrupt`; the current holder keeps renewing and releasing |

### 3.1 The fifteen cross-service scenarios (tests `test_01`…`test_15`, all simulation)

| # | Scenario | Result |
|---|---|---|
| 1 | marker created, lease not | initializer resumes; others busy within the grace, `LeaseMissing` after |
| 2 | lease exists, marker absent | holder unaffected; every acquisition `LeaseCorrupt` |
| 3 | marker exists, lease absent (after use) | `LeaseMissing` for everyone (commit present) |
| 4 | failure between the two operations | `LeaseUnavailable`; retry by the same handle completes |
| 5 | timeout after marker creation | read back, own marker, continue |
| 6 | timeout after lease creation | `LeaseUnavailable`; next call adopts the landed write and writes the commit |
| 7 | two (eight) concurrent initializations | one winner, the rest `LeaseBusy`, never break-glass (30 repetitions) |
| 8 | repetition of the same operation | idempotent; one marker write |
| 9 | marker of another scope | `MarkerCorrupt`, no lease written |
| 10 | corrupt marker (not JSON; field changed after the digest) | `MarkerCorrupt` |
| 11 | GCS unavailable | no lease without a confirmed marker; a running holder keeps renewing |
| 12 | Firestore unavailable | `LeaseUnavailable`; `LeaseLost` past the local deadline |
| 13 | process interrupted during initialization | the restarted execution resumes only after the first process's bound; another run never |
| 14 | old process resumes | `LeaseLost` on renew and on `verify()` |
| 15 | recovery after partial failure | `admin_recover` (audit reference required) writes a released lease at `min_generation`; acquisition continues above it; recovery never overwrites |

### 3.2 Legitimate incomplete initialization

Distinguishing an initialization that never finished from a lease that existed and was deleted:
the **commit** record. Without it, the lease was never confirmed to exist, so a restart of the
same execution may resume once the original process cannot still be running (its platform bound).
Anyone else is refused and must go through recovery.

### 3.3 Residuals

- The lease was created, its commit write failed, and an admin then deleted the lease: this looks
  like an incomplete initialization; only a restart of the same execution could recreate it, at
  generation 1. Narrow (needs a failed commit write, an admin deletion and a restart of the same
  execution); consumers' fence records still refuse generation 1 if they saw a higher pair.
- An identity with update on the lease database can overwrite the lease (it cannot delete it):
  detected, not prevented.
- A compromised holder identity can bypass this code and create a lease document where none
  exists: IAM create cannot be limited to "only with a marker". Mitigation: audit logs (case 10),
  separate identities, the recovery identity outside automation.

### 3.4 Administrative recovery

`admin_recover()` run by `pdr-recovery` (create/get on the lease database, create/get on the
genesis bucket; no delete anywhere; no GitHub trust; impersonated by the owner only for a recorded
recovery, the grant itself an owner step): requires an audit reference and a reason, refuses if a
lease document exists, writes a **released** lease at `min_generation` with a `recovery` block, and
the missing genesis records. Procedure: doc 11 (break-glass); `min_generation` from consumer fence
records and Data Access logs.

## 4. Identities (§3.4)

| Identity | Lease database | Genesis bucket | Notes |
|---|---|---|---|
| `pdr-deploy` (orchestrator/campaign holder) | holder (create, update, get) | create, get | cannot change the database, the bucket, the watchdog or the scheduler (G2, G10 expectations) |
| `pdr-cleanup` | holder | create, get | — |
| `pdr-watchdog` | holder | create, get | control identity, no GitHub trust |
| `pdr-run` | reader (get, list) | — | never writes the lease |
| `pdr-audit` (auditor) | reader | get, list | — |
| `pdr-recovery` (administrative recovery) | create, get | create, get | kind `recovery`: no GitHub trust, not an automation identity |

Nobody holds `datastore.entities.delete`, `datastore.databases.update/delete/create`, or delete or
update on the genesis bucket (checker G2/G11; expectations G10: 76 deny, 35 allow). The deployment
identity cannot disable security or cleanup: no Firestore database administration, no bucket
update, no scheduler or watchdog job changes (existing G2/G10). Two-project model unchanged: both
the database and the bucket are in the control project.

## 5. Terraform (offline, mock provider)

Bootstrap: `firestore.googleapis.com` enabled; `google_firestore_database.leases` (named,
us-central1, `FIRESTORE_NATIVE`, delete protection enabled, PITR disabled, `deletion_policy =
DELETE` so the shutdown is an explicit two-step owner action); `module.genesis_bucket` (versioned,
soft delete 7 d, retention 90 d unlocked, never force-destroyed). Budgets now take the billing
account's currency (`budget_currency`, `budget_rate`): G-08 showed a BRL account refuses USD
budgets. Guardrails: `firestore_database` bindings rendered as project bindings conditioned on the
database name (`resource.name.startsWith("projects/<p>/databases/pdr-leases")`, the shape G-08
used); env `PDR_GENESIS_BUCKET`, `PDR_LEASE_DATABASE` for the watchdog.

## 6. Authenticated validation plan (not authorized; §3.5)

Recommended: **inside the definitive bootstrap acceptance (G-05 + G-08 real IAM)**, not a new
temporary project: the real database and bucket are the ones to validate, and their IAM is the
real model. After bootstrap, a self-test with deployment ids `selftest-<date>-<n>`:

1. the fifteen scenarios of §3.1 that need no fault injection inside Google (1, 2*, 3*, 5, 7, 8,
   9, 10, 13, 14, 15; * the loss is produced by the owner's identity);
2. IAM: holder delete on the lease → 403; holder overwrite/delete on genesis → 403; create over
   existing genesis → 412; recovery identity delete → 403; deploy identity database update → 403;
3. fencing: write-back by a holder identity (generation repeats, pair increases);
4. audit: Data Access entries for each of the above.

Criteria: every expected code observed; no unexpected allow; state and records as in §3. Cost:
a few hundred Firestore and GCS operations [E: well below USD 0.05], inside the bootstrap line;
self-test documents stay as released leases (holders cannot delete them; the owner removes them
at the definitive shutdown). Authorization needed: G-05 (bootstrap) and G-08 for the real IAM,
explicitly including this self-test; S-01's authorization does not cover it.
