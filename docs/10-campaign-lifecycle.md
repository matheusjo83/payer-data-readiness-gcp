# 10. Campaign lifecycle, lease and Terraform state

Status: accepted design (ADR 0008, brief §5), revised 2026-12-11. Offline implementation from
v0.2.0 in `lifecycle/pdr_lifecycle/`. Labels as in document 03.

## 1. Flow

| # | Stage | Identity | Blocks on |
|---|---|---|---|
| 1 | Preflight: release gate, region, project IDs, inventory of the campaign project empty of foreign resources, inputs staged with SHA-256 | audit | any mismatch |
| 2 | Authorization check: the approval record for this campaign ID exists in `docs/05-approvals.md` at the commit being run; GitHub environment approval | — | missing approval |
| 3 | Cost estimate: `tools/cost/estimate.py` for this campaign's parameters ≤ the authorized amount | — | non-zero exit |
| 4 | Lease acquisition (section 3) | deploy | lease held |
| 5 | Registry entry `registry/<deployment_id>.json` (`active`, `expires_at`, commit, run ID) | deploy | write precondition fails |
| 6 | `terraform plan` (campaign root, state `campaigns/<deployment_id>/`) saved as artifact, digest recorded | deploy | destroy or replace of anything outside the campaign |
| 7 | Deploy (`apply` of the saved plan) | deploy | — |
| 8 | Smoke test | run | failure → go to 12 |
| 9 | Functional tests (upstream checks through the adapters) | run | failure recorded, continue to 12 |
| 10 | Benchmark (C1: none or minimal) | run | — |
| 11 | Failure tests (C1: one) | run | — |
| 12 | Evidence export: copy to the evidence bucket, download to the runner, verify SHA-256 **outside GCP** | run | export failure → keep resources, alert, cleanup waits for the TTL rule |
| 13 | Destroy: `terraform destroy` then label- and registry-scoped sweep of service-created leftovers | cleanup | — |
| 14 | Residual audit, per service (section 4) | audit | any unknown → not `audited-clean` |
| 15 | Cost reconciliation after billing data settles (24–48 h, never sooner) | audit | — |
| 16 | Lease release | cleanup | — |
| 17 | Final report | — | — |

Every resource carries labels `pdr_project=payer-data-readiness`, `pdr_deployment_id`,
`pdr_expires_at` (epoch seconds), `pdr_campaign`. Labels are for inventory and cost; ownership
needs registry + state + labels to agree (document 07).

## 2. Failure handling

| Event | Behaviour |
|---|---|
| Preflight or authorization fails | Stop before the lease; nothing to clean |
| Partial deploy | Continue at 12 with whatever exists; destroy uses state plus sweep |
| Smoke, benchmark or failure test fails | Record, continue at 12 |
| Manual cancel, runner loss, timeout, auth loss | GitHub `always()` steps are attempted but **not relied on**: the independent `cleanup.yml` (manual or scheduled) and the watchdog (GCP-side, no GitHub dependency) recover |
| Operational target reached (C1: USD 3.00, meter from elapsed time × priced rate) | Stop new work, go to 12; export, destroy and cleanup continue inside the emergency margin (C1: USD 2.00, Q-08) |
| Emergency margin exhausted | Cleanup still continues (a needed cleanup is never stopped for cost); the overrun is recorded as an incident (ADR 0012) |
| Export fails | Resources holding evidence are not destroyed; watchdog acts only on billable compute and databases after the TTL **and** a 2-hour grace, and only after it copies what it can [H] |
| Partial destroy | Registry stays `destroying`; next cleanup run resumes idempotently |
| Audit fails | Status `audit-incomplete`; never `audited-clean` |

### 2.1 Pipeline step retries and ambiguous outcomes (fourth brief §6)

Documentary facts [D] (pages read 2026-12-11; Workflows connectors overview, `jobs.run` connector
reference, `http.default_retry_predicate_non_idempotent`, Cloud Run v2 `jobs.run` and
`jobs.executions.list` references, AIP-194):

- Connectors apply a non-idempotent retry policy to POST: they retry 429, 503 and
  `ConnectionFailedError` themselves; the `jobs.run` connector raises `HttpError` for ≥ 400
  "excluding 429 and 503". The idempotent default (`http.default_retry_predicate`) also retries
  502, 504, `ConnectionError` and `TimeoutError`.
- `RunJobRequest` has `validateOnly`, `etag` (the job's fingerprint, not a request id) and
  `overrides`: **no idempotency key or request id**. `executions.list` has `pageSize`,
  `pageToken`, `showDeleted`: **no filter**.
- AIP-194: `RESOURCE_EXHAUSTED` (429) "should not be automatically retried"; it says nothing about
  whether a side effect happened. **No page found states that a 429 or 503 from `jobs.run` means no
  execution was created**; that the connector retries them suggests Google treats them as safe,
  which is an inference [H], not a guarantee.
- Residual outside this project's control: the connector's own retry of a 503 that had in fact
  been accepted would create a second execution that the workflow never sees as an error.

Design (`infra/workflows/pipeline.yaml`):

| Element | Behaviour |
|---|---|
| Intent id | `PDR_INTENT_ID = <campaign run>/<job>` in `overrides.containerOverrides[].env` (the runtime SA already has `run.jobs.runWithOverrides`) |
| Before each step | list the job's executions; one with the intent that succeeded → adopted, not re-run; any other match (running, failed, several) or more than one page → stop `needs_reconciliation` |
| Workflow-level retry | **none**; the step is invoked at most once per workflow execution |
| Ran and failed (`OperationError`) | `failed` |
| Refused before start (400, 401, 403, 404) | `rejected` [H: a 4xx creates nothing] |
| 429, 5xx, `ConnectionError`, `TimeoutError`, response without name | reconcile from the listing: exactly one succeeded execution → continue; none, running, failed, several → stop `needs_reconciliation` |
| After each step | the same listing: anything but exactly one succeeded execution (a duplicate from the connector's retry included) stops the sequence |
| Listing unavailable | the workflow fails; nothing is started |
| Orchestrator restart (new workflow execution, same campaign run) | finished steps adopted, a running one stops the sequence |

`needs_reconciliation` is never followed by an automatic re-run: the controller (or the owner)
decides from the listing (wait, cancel the extra execution, or re-run with a new campaign run id).
Absence in the listing is not proof that nothing was created (eventual consistency [H]); a 429 or
any ambiguous outcome with nothing listed still stops.

| Case | Shown by | Level |
|---|---|---|
| 400/403/404, 429, 500/502/503/504 after start, 500 with nothing created, connection lost before/after start, timeout, accepted and still running, no id returned, duplicate, orchestrator restart (finished and running), other campaign run, listing unavailable, second page | `tests/test_workflows_harness.py` (19 tests) | simulation of documented semantics |
| Real error shapes (`tags`, `code`), `Execution.template` carrying the overrides, `succeededCount`/`taskCount` semantics, listing consistency, connector internals | — | **hypothesis until an authenticated spike (G-10/G-13)** |

### 2.2 Duplicate executions: prevention in the step itself (fifth brief §8)

The reconciliation above **detects** a duplicate after the fact; it does not stop a second
execution created by the connector's own retry from running the step's side effects. Prevention
at the application level is the **step claim** (`runtime/pdr_step/claim.py`, offline):

| Question (brief §8) | Answer |
|---|---|
| Unique id per execution | `CLOUD_RUN_EXECUTION` (set by Cloud Run [D]) or `PDR_EXECUTION_ID`, recorded in the result and the claim |
| Unique id per step | `PDR_INTENT_ID = <campaign run>/<job>` (already passed by the workflow) |
| Persistent record and atomic right to run | `claims/<intent>.json` created with a create-only condition (GCS `ifGenerationMatch=0`, Firestore `exists=false`, local `O_EXCL`): exactly one execution wins |
| Deduplication | every other execution of the same intent runs nothing, exits **4 (duplicate)** and writes `<step>.duplicate-<execution>.json`; the winner's result file is never replaced |
| Completion state | the winner writes `succeeded`/`failed`/`refused` into the claim, conditional on its own generation |
| Interrupted execution | a claim left `running` is never taken over: a later execution exits `duplicate` with `needs_reconciliation` (no automatic re-run, A-07) |
| Side effects and partial completion | upstream steps are not transactional; an execution that dies after its effects and before recording the outcome leaves `running` → reconciliation inspects the data (upstream's own checks: `cdc-reconcile`, API checks) |
| Cap reached (T1, doc 06) | `PDR_STOP_NEW_AFTER` (UTC, set by the workflow to cap − 0.5 h): after it no step starts, exit **5 (past cut-off)**, whether or not the campaign holds its lease; an unreadable value refuses too (fifth brief §4) |
| Two executions starting simultaneously | tested: two threads, one runs (`make` called once), the other exits 4 (`tests/test_pdr_step.py`); over the lease store protocol as well |

Limits: the claim prevents duplicates only among executions sharing the claim store and the intent
id; it is **not exactly-once** (a crash between effect and record is possible; an execution that
never reaches the claim write is not counted); the claim store must be reachable (an unreachable
store fails the step, never runs it unclaimed — to wire with the GCS backend when the pipeline
image runs on GCP, G-10/G-13). Whether two executions of the same Cloud Run job really start after
a connector retry is **not observed** (needs an authenticated run; not part of G-08).

## 3. Lease (mutual exclusion of campaign, cleanup and watchdog)

Object `leases/<deployment_id>.json` in the control project's state bucket.

- **Acquire:** write with `ifGenerationMatch=0` (only if absent) [D: 412 if a live version exists].
- **Renew / take over / release:** read the object and its generation, write with
  `ifGenerationMatch=<generation>` [D: strongly consistent read-after-write]. Release is an
  overwrite to `released`, never a delete. **Correction (v0.2.0):** replacing an object requires
  `storage.objects.delete` as well as `storage.objects.create` [D: Cloud Storage IAM permissions,
  "In order to replace existing objects, both storage.objects.create and storage.objects.delete
  permissions are required", read 2026-12-11], so every lease holder necessarily has delete on
  `leases/`; the v0.1.0 statement "no SA gets `objects.delete` on `leases/`" was wrong. Mitigation:
  the lease code never deletes; versioning and soft delete keep a deleted lease; a deletion acts as
  a forced release that the previous holder detects at its next conditional write (threat T-18,
  `tests/test_lease.py`). This is a difference from AWS, where a deny on `s3:DeleteObject` makes the
  lease undeletable. **Review (doc 23):** acquisition now judges an absent lease from its newest
  noncurrent version (fail-closed if unreadable), numbering continues, intents are handed over,
  and restored versions are never adopted; holders therefore also need `storage.objects.list`
  (bucket level) and `get` on noncurrent versions of `leases/` [H: prefix conditions on
  noncurrent versions, G-08]. Alternative store: ADR 0013 (proposed).
- **Content:** holder kind (campaign / cleanup / watchdog), deployment ID, GitHub run ID or
  execution ID, holder nonce, generation observed, `acquired_at`, `heartbeat_at`, `expires_at`.
- **Heartbeat:** every 60 s by conditional write; a lost precondition means the lease was taken:
  the holder **stops issuing new destructive calls immediately**.
- **Fencing:** GCS generation numbers are monotonic per object, so the generation acts as a fencing
  token **for writes to the lease and registry objects**. GCP resource APIs (Cloud SQL, Cloud Run)
  do not accept a fencing token [H], so a stale holder could still complete a delete it had already
  issued. Mitigation: every destructive call is preceded by a lease check, calls are short, and
  long-running operations already started are recorded in the registry (`operations[]`) so the next
  holder waits for them instead of re-issuing them.
- **Expiry is not authorization:** takeover requires the lease expired **and** the holder inactive
  (GitHub run finished or cancelled, or the watchdog execution ended) **and** the registry state
  allows it.
- **Tests (offline, fake GCS implementing the documented precondition semantics):** concurrent
  acquire, stale renew, takeover of a dead holder, refused takeover of a live one, lost connectivity
  during heartbeat, resumed old process, abrupt kill, ambiguous writes, deletion as forced release,
  cleanup versus deploy, and the `GCSStore` request shapes (every write carries `ifGenerationMatch`).
  Implemented in v0.2.0: `lifecycle/pdr_lifecycle/lease.py` (adapted from AWS with provenance,
  doc 17) and `tests/test_lease.py` (28 tests). A real conditional-write test is level A
  (authorization G-08).

## 4. Residual audit inventory (per service, filtered by project and label)

Cloud Run jobs, executions, services, revisions; Cloud SQL instances, **backups retained after
deletion**, operations in progress; Workflows and executions; Cloud Scheduler jobs; GCS buckets,
objects, soft-deleted objects; Artifact Registry (control project, not deleted); Secret Manager
secrets and versions; VPC networks, subnets, PSA ranges and peering, firewall rules, addresses;
Compute Engine VMs and disks (G-A control); Logging sinks and log buckets; Monitoring alert policies.
A service that cannot be listed makes the audit **incomplete**, never clean.

## 5. Terraform and state

| Root | State location | Applied by | Destroyable by campaign workflows |
|---|---|---|---|
| `bootstrap` | local first, then migrated to `gs://<state>/bootstrap/` (gate G-06) | owner, locally | **no** |
| `guardrails` (SAs, WIF, custom roles, watchdog, buckets' IAM) | `gs://<state>/guardrails/` | owner or a reviewed workflow | **no** |
| `campaign` | `gs://<state>/campaigns/<deployment_id>/` | deploy / cleanup SAs | yes, its own prefix only |

The `gcs` backend supports state locking [D]; the bucket has object versioning (recommended by the
backend documentation [D]) and soft delete. Terraform, providers, TFLint, Checkov and actions are
pinned; never versioned: state, binary plans, credentials, billing identifiers. Any backend change,
import or migration needs its own authorization.
