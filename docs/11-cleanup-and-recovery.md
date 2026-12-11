# 11. Cleanup, watchdog and emergency recovery

Status: accepted design (ADR 0008, brief §5), revised 2026-12-11. Offline implementation and tests
from v0.2.0 (`lifecycle/pdr_lifecycle/cleanup.py`, `watchdog.py`). Before the first authenticated
campaign the shutdown and recovery mechanisms must be implemented and sufficiently tested offline;
before experimental load they must also be validated on GCP with a minimal, separately authorized
scope (backlog 0.7-07). Labels as in document 03.

## 1. `cleanup.yml` (independent of deploy and run)

| Mode | Permissions in effect | Does |
|---|---|---|
| `plan` | read-only: the job impersonates the **audit** SA, which has no write role [H: GCP has no session-policy equivalent of AWS; read-only is achieved by using a read-only identity] | guards, cross-check (registry ∩ state ∩ labels ∩ project ∩ region), inventory, eligible set, plan artifact with SHA-256 |
| `execute` | cleanup SA | acquires the lease, revalidates the plan digest and the eligible set, destroy, sweep, records operations |
| `verify` | audit SA + lease/registry write | residual audit, registry status, lease release, sanitized report |

Ownership rules (revised in the v0.2.0 review): kinds without labels in GCP (networks,
subnetworks, firewall rules, service networking connections) are owned by name prefix, state and
project; labels missing on a named resource in the state are label drift (a warning), so stripping
labels cannot stop the cleanup; labels naming another deployment, another project or region, or a
labelled resource without the prefix are inconsistencies; a resource whose name and labels agree
but which is missing from the state is an orphan, reported, never deleted silently, eligible only
with an explicit `include_orphans` decision recorded in the plan, and it does not block the rest.
Asynchronous deletes are reconciled: an operation counts as done only when reported DONE **and**
the resource is absent from a fresh inventory. Verify reports remaining resources by kind and the
billable ones separately.

Rules: idempotent; partial failures resume; any ownership divergence blocks destructive calls;
evidence is preserved before its holders are deleted; `audited-clean` only if every service was
listed, nothing remains, no operation is pending and ownership is consistent.

## 2. Watchdog (GCP-side, independent of GitHub)

Cloud Scheduler (control project) → Cloud Run Job `pdr-watchdog` with its own SA and no GitHub
trust. Hourly [E: USD ~0.4/month at 30 s per run].

**Rule 1 (registry).** It acts only when **all** hold: registry entry `active` past `expires_at`; labels match; the resource
is in the campaign project and region; the lease is free, released, or expired with an inactive
holder; no real activity in the last 30 minutes (job executions running, Cloud SQL connections,
API request logs) [H: signals to validate]. It stops/deletes only billable items (Cloud Run
services and running executions, Cloud SQL instances, VMs), records evidence, and leaves the full
cleanup to `cleanup.yml`. Retries are bounded (3), executions time-limited (10 min).

**Rule 2 (hard age cap, no organization, ADR 0003).** Nothing billable may live in the campaign
project longer than `hard_max_age_h` (configured in the watchdog's own deployment, which campaign
identities cannot change; guardrails variable `watchdog_hard_max_age_h`, **default 6 h**, bounded
1–24 h). The default was 8 h in v0.1.0; the FinOps revision showed that with 8 h the
forged-registry path of C1 reaches about USD 5.71, over the C1 limit, while 6 h gives USD 4.52
(scenario `c1_age_cap_path`, doc 06). A campaign that needs more than 6 h of infrastructure needs
the owner to raise the cap first, in the guardrails root (decision Q-17). A billable resource older than the cap is selected even if its labels
or registry entry say otherwise, because labels and registry are writable by the deploy identity
and nothing permanent belongs in the campaign project. The lease is still respected: an active,
unexpired holder delays the action, never cancels it.

Modes: `dry-run` (default, built first), `act` (separate authorization, gate G-11). Any mode
value other than exactly `act`, or `act` without an authorization record, runs as dry-run. The
watchdog stays in dry-run until that authorization; an authenticated act-mode validation with
minimal scope is required before C1 (Q-17).

Per-run bound (reviewed): at most 10 actions per batch, chosen most expensive first (Cloud SQL,
the API service, VMs, executions, disks), so the bound defers the cheapest resources, never a
database. When selections remain, the same execution re-lists the inventory and decides again,
up to 3 batches and 8 of its 10 minutes; anything left goes to the next scheduled run and is
reported (`more_pending`). A deleted lease is judged from its last version, not treated as free.

The cap is not a guarantee of financial shutdown at the cap: scheduler interval and delay, failed
invocations, discovery and asynchronous deletion add hours (doc 06 "Shutdown timing"). For C1 a
5 h cap is recommended (doc 06 envelopes; decision at G-13).

Offline implementation (v0.2.0): `lifecycle/pdr_lifecycle/watchdog.py` (`decide`, `run`) and
`tests/test_watchdog.py` (14 tests: each rule-1 condition required, recent activity and held leases
delay, age cap selects whatever labels or registry say, unknown or future creation times are
reported but not acted on, control project and non-billable kinds never selected, at most 10
actions per run, act mode without authorization is a dry run). Cleanup:
`lifecycle/pdr_lifecycle/cleanup.py` and `tests/test_cleanup.py` (19 tests: idempotence, partial
provisioning, interrupted campaign recovered after lease takeover, six kinds of ownership
divergence each blocking every destructive call, protected names and the control project, intent
write before each call, lease loss stopping the run, evidence holders waiting for verified export,
pending long-running operations not re-issued, tampered plans refused, listing gaps giving
`audit-incomplete`). All level S (simulation); GCP adapters and the minimal real test are v0.7.0.
Emergency disable: pause the scheduler job (owner) — documented, and tested in dry-run.

## 3. Budget alerts

A budget on the billing account (or scoped to the two projects) with thresholds at USD 1, 2, 3
(C1 target), 5 (C1 limit) and 25, 40, 50 (cumulative), notifying e-mail and Pub/Sub. **Alert only:** "an alerts-only budget
doesn't automatically cap usage or spending" and notifications can take hours [D]. The documented
"disable billing" automation removes billing from the project, "shutting down all resources" that
"might be irretrievably deleted" [D]. **Decision Q-09: billing is never disabled automatically**;
financial shutdown comes from cleanup, watchdog, operational limits and controlled removal, and
nothing may affect other projects of the account or block recovery.

## 4. Emergency procedure (owner, break-glass)

1. Pause the watchdog scheduler only if it misbehaves; otherwise leave it running.
2. Delete the deployment's Cloud Run service (the API stack bills while its instance lives).
3. Delete Cloud SQL instances of the deployment (after evidence copy, if possible).
4. Run `cleanup.yml` `plan` then `execute`; if GitHub is unavailable, run the same tool locally
   with the owner's credentials (never a key file).
5. Run the audit; record everything in the work log and the campaign evidence.

Exact commands are written and dry-run tested before C1 (backlog 0.7-06).

## Watchdog review (third brief §8)

| Topic | Behaviour (tests in `tests/test_watchdog.py`) | Finding |
|---|---|---|
| 3 batches of 10, 480 s | most expensive kinds first; databases never deferred; re-list between batches; leftovers to the next run | kept |
| Overlap between invocations | job timeout 600 s < Scheduler interval 3 600 s: hourly runs do not overlap. **But** Scheduler retries once (`retry_count = 1`): a trigger whose response was lost can start a second execution while the first runs | **fixed:** acting needs the watchdog's own lease (kind `watchdog`, runtime bound 600 s); the second execution only reports (`ExecutionSafetyTest`) |
| Lease lost mid-batch | every delete is preceded by an intent write (fencing) | stops before the next delete |
| API failures | **finding:** one failing delete aborted the whole batch | **fixed:** failure recorded, batch continues, the resource is re-decided after re-listing; bounded by MAX_BATCHES, reported in `failed` |
| Asynchronous deletes, partial deletion | resources reported `gone` are skipped; `acted` lists accepted requests, not completions; cleanup `reconcile` confirms absence | kept |
| Dependencies vs cost priority | the watchdog selects billable kinds only (Cloud SQL, Cloud Run, Compute instances and disks); networks, connections and firewalls are left to cleanup. An attached disk fails until its instance is gone, then succeeds after re-listing (the failure path above) | priority by cost does not block: dependency failures are retried, never forced |
| Unlabelled, orphan, forged registry, absent lease, unavailable history | rule 2 (age cap) acts on age alone; absent lease judged from history (`effective_record`); unreadable history → `unknown` → rule 1 does not act, rule 2 still does | kept |
| C1 cap (A-06) | per-campaign caps from configuration, never from labels alone: an unknown or missing `pdr_campaign` label gets the strictest configured cap | new; 6 h global default unchanged |
| Mode | dry-run; act needs the G-11 authorization record and the lease | unchanged; real act mode blocked |
| Residual | `now` is not advanced between batches (ages slightly understated, conservative); retries within a run are bounded to 3 | documented |

## Watchdog review, fourth brief (§7)

New tests (`ExecutionSafetyTest`, `RuleTwoTest`): own lease store unavailable → nothing deleted;
lease expired during the run but not taken over → the next intent (a conditional write) proves
exclusivity and continues; taken over → the run stops; failed intent write → no delete; failure
after the delete was sent → not re-sent once the resource shows DELETING; every batch failing →
reported, the next execution continues; a held lease defers rule 2 at most `LEASE_DEFERRAL_H`
(1 h) past the cap, then the resource is selected. Each delete needs ≥ 60 s of lease validity.

**Finding fixed:** before, a lease that stayed "held" (a compromised holder renewing without end)
deferred the age cap indefinitely: fail-closed could keep billing resources alive for ever.

**Fail-closed limits that remain:** if the watchdog's own lease store is unavailable, or the
inventory is incomplete, the watchdog deletes nothing (by design). Costs then continue until a
human acts: the break-glass procedure below.

## Break-glass procedure (manual, never automatic)

Trigger: billable campaign resources older than the cap + 2 h, and the watchdog reporting that it
cannot act (lease unavailable, `LeaseMissing` from a genesis marker, inventory incomplete).

1. The owner records an authorization in the work log: time, reason, resources (by inventory key).
2. The owner, with their own authenticated account, runs the cleanup tool in plan mode against
   the **campaign project only**; reviews the plan (protected resources and the control project
   are excluded by the tool, not by the operator's care).
3. Execute only the reviewed plan; verify with a fresh inventory; reconcile asynchronous deletes.
4. Export the evidence (plan, execution log, inventory before/after) and add a ledger entry.
5. Repair the cause (lease store, marker, inventory permissions) before the watchdog is trusted
   again; a lease refused by its genesis marker is re-created only after this review, by the
   owner, and recorded.

Scope: no new standing identity, no permission added to automation, no cross-project path; the
control plane is never touched by break-glass. Status: documented procedure; a dry-run rehearsal
belongs to G-11/G-13 preparation (authenticated, blocked).
