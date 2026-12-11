# 29. A-09 offline studies: S-02 authenticated plan, S-03 A versus B, claim recovery, SD-02

Status: 2026-12-11. Everything here is offline. Nothing in this document is authorized to run on
GCP. S-02 and S-03 authenticated stay blocked (A-09 §18).

## 1. S-02: minimal authenticated plan (A-09 §8)

| Item | Plan |
|---|---|
| Objective | turn the L/H rows of doc 19 "S-02 fifth-brief separation" into measured Cloud SQL facts, without changing upstream CDC semantics |
| Resources | one temporary project (same pattern as S-01: label, no parent, isolated gcloud config); one Cloud SQL for PostgreSQL 16 instance, Enterprise, zonal, `db-custom-1-3840`, 10 GiB SSD, storage auto-increase **off**, flag `cloudsql.logical_decoding=on`, private IP not needed (local client through the Cloud SQL Auth Proxy with an impersonated token); no Cloud Run, no Compute Engine |
| Identities | owner impersonating `pdr-s02-admin` (Cloud SQL admin on the project only, no Owner); database roles: the REPLICATION user in `cloudsqlsuperuser` and a role without REPLICATION as negative control |
| Cases | (1) server version; (2) wal2json `format-version 2` with upstream's options against the same batch as the local drill; (3) slot create, peek, advance, drop as the non-superuser; (4) whether `GRANT EXECUTE ON pg_switch_wal()` and `pg_checkpoint` are possible; if not, the drill's alternative WAL push; (5) the `max_slot_wal_keep_size` flag: settable or not; (6) a stalled slot for 20 min under a write loop: WAL GiB/h measured; (7) instance restart: slot and `confirmed_flush_lsn` kept; (8) upstream `seed` and `cdc-check` through the proxy, unchanged; (9) the Cloud SQL stop/start adapter of S-03 checks 6–7 (`activationPolicy` NEVER/ALWAYS), with the post-condition read and timings measured |
| Deadlines | the S-01 model: provisioning 25 min (instance creation takes minutes [H]), stop new tests T0+85 min, cleanup start T0+90, planned end T0+110, window 2 h, cleanup-only extension to T0+150 |
| Cost [E] | instance 2 h × (0.0413 vCPU + 3.75 × 0.007 GiB) = USD 0.14; SSD 10 GiB × 2 h = 0.005; proxy egress negligible; **0.14 nominal, 0.18 with 30 %, 0.25 if cleanup runs to the 150-min end**; proposed envelope **USD 0.50** on the spikes line (exposure would then be 1.67 + 0.50 + 0.50 = 2.67 ≤ 7.00) |
| Cleanup | delete the instance (no deletion protection on the spike instance) → service account → project; verify absence; record pending cost |
| Evidence | per case: command, result, L/D/H/M label; WAL growth curve; adapter timings |

**Running S-02 inside a future campaign** (for example C1, which needs Cloud SQL anyway) saves one
provisioning round, about USD 0.05 [E]. It mixes a spike that can fail into a measured campaign,
and a failed drill would consume C1's window. **Recommendation: a separate S-02 with its own
envelope**, before C1. It is not authorized.

## 2. S-03: alternative A versus B (A-09 §9)

- A: HAPI as a separate Cloud Run service in every campaign.
- B: the split topology only in the failure campaign; one service elsewhere.

| Criterion | A | B |
|---|---|---|
| Fidelity of checks 10–12 | high: HAPI scaled to 0 is an unreachable server for the gateway | the same, in the failure campaign |
| Equivalence of C1 to upstream | the topology differs from the one-service design (ADR 0001) in every campaign; closer to upstream compose (HAPI its own container) | C1 keeps the approved one-service design; the failure campaign differs |
| Results comparable across campaigns | yes, same topology everywhere | no, two topologies; every comparison must state which one |
| Cost [E] | a second service: instance time plus cold start per campaign, about +USD 0.05–0.10 per C1 at the C1 scale | that cost only in the failure campaign |
| Complexity | one topology; more IAM (service-to-service auth), two services in Terraform | two topologies to keep, test and document |
| Security | internal ingress on both; one more service identity | as A, only in that campaign |
| Production architecture impact | changes ADR 0001 (needs an ADR) | none for C1; a documented test-only divergence |
| AWS/Azure comparability | close to AWS (HAPI its own task) | partial |
| Risk of hiding a difference | low | medium: a pass in the failure campaign could be read as valid for C1 |

**The 12 checks stay as they are.** Five are portable unchanged and four depend on the Cloud SQL
adapter: their class is **partial** until an authenticated run shows the same outcomes, and an
instance stop takes minutes, not seconds. Three need the split: **none** in the one-service
topology, and **integral or partial** under A/B, decided after the run. No check is removed, and a
refused check stays exit 2.

**Recommendation: A**. It gives one topology with comparable results and is closest to upstream.
Its cost difference is small. It needs an ADR that amends ADR 0001 and the owner's decision. B is
the fallback if the second service's cost or complexity proves too high.

**Offline adapter (finished).**

- **Post-condition.** The Cloud SQL backend now reads the instance after the operation's `DONE` and
  succeeds only if the requested `activationPolicy` is shown (or `RUNNABLE` after a restart).
- **Failures.** An unreadable or mismatched state is a failure. Transient 5xx while polling are
  retried, and a timeout fails.
- **Tests.** In `tests/test_pdr_step.py`. No real stop/start was run.

## 3. Workflows deduplication: abandoned claims (A-09 §10)

| Point | Answer |
|---|---|
| Who decides | a human (operator), or the reconcile step with a recorded human decision; never an automatic takeover |
| Preconditions | claim `running`; older than the job's maximum runtime (the execution cannot still be alive under Cloud Run's task timeout); unchanged since it was inspected (generation); operator, reason and audit reference given |
| Effect | the claim becomes `abandoned` with the audit fields and a `retry_intent` (`<intent>/retry-N`). The old intent id stays closed: a new execution of it is a duplicate (exit 4) |
| Late original execution | its `finish` is conditional on its own generation and fails, so the abandonment is never overwritten |
| Two operators | the conditional write lets only one succeed |
| Partial effects | not undone. The operator inspects the data (upstream's own checks) before deciding; the retry is a new intent and upstream steps are re-runnable by design |
| Implementation | `runtime/pdr_step/claim.py` `abandon()`, tests in `tests/test_pdr_step.py` (`AbandonedClaims`) |

Trade-off:

- **What the procedure removes.** An automatic takeover after a timeout would save operator time.
  It would also re-run a step whose first execution may have partly committed: a duplicate effect,
  and exactly the ambiguity A-07 forbids resolving silently.
- **What it costs.** The explicit procedure costs one human decision per stuck step. A stuck step
  can therefore stop the campaign until that decision is made. The campaign cap still bounds the
  spend, and cleanup is never blocked by a claim.

## 4. SD-02 (A-09 §11)

Kept as decided (doc 25). The authenticated S-01 ran with its own Python environment
(`PDR_S01_PYTHON`), outside the Checkov environment, as required.
