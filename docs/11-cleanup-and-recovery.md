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
value other than exactly `act`, or `act` without an authorization record, runs as dry-run.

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
"might be irretrievably deleted" [D]: offered as option Q-09, **not recommended** as a default
because it could destroy evidence and the state bucket.

## 4. Emergency procedure (owner, break-glass)

1. Pause the watchdog scheduler only if it misbehaves; otherwise leave it running.
2. Delete the deployment's Cloud Run service (the API stack bills while its instance lives).
3. Delete Cloud SQL instances of the deployment (after evidence copy, if possible).
4. Run `cleanup.yml` `plan` then `execute`; if GitHub is unavailable, run the same tool locally
   with the owner's credentials (never a key file).
5. Run the audit; record everything in the work log and the campaign evidence.

Exact commands are written and dry-run tested before C1 (backlog 0.7-06).
