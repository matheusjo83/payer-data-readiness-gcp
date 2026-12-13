# Pre-G-14 operational review and definitive S-02B runbook (A-21)

Status: offline preparation. **G-14 is not authorized.** Nothing in this document has been
executed against GCP; no API was enabled, no identity created, no permission granted, no billing
queried. Labels: [M] measured, [D] documented, [E] estimate, [H] hypothesis, [P] pending.

Builds on doc 36 (A-17 design), doc 38 (EEF-19/20, A-20 and the A-20.1 review in §10). The G-14
authorization proposal is a separate document: doc 40.

## 1. Baseline

`main` at `d468ed87ef86ea894dd9372b8d41154889d035c6` (PR #8), clean tree, one worktree, no open
PR. `protect-main` active with four required checks (python, terraform, checkov, images) and no
bypass. v0.4.0 Latest. EEF kit 1.0.0 (tar `70718580…`) and adapter `eef.providers.gcp` 1.0.1
unchanged. Branch `pre-g14-hardening`; the A-20.1 record (`06a42b2`) is incorporated as `589a7e9`
(identical diff), and branch `docs/a20-1-close` is kept until integration.

## 2. A201-F1: safe publication of reports (`tools/security/safe_publish.py`)

| Requirement | Implementation |
|---|---|
| Isolated staging outside the public tree | `tempfile.mkdtemp` under the system temporary area; a staging root inside the public tree is refused |
| Restricted permissions | staging directory 0700, produced files 0600 until publication |
| Sanitized inputs only | `publish_report` refuses a document with any EEF-20 finding before generating |
| Every file verified | inventory of every entry; each file checked; nothing is skipped by suffix |
| Independent detectors and kit scanners | `EvidenceSanitizer.findings()` (repository rules + kit sanitizer with the GCP pack) **and** the kit's `scan_path` over the staging tree |
| Content, metadata, names, manifests, nesting | raw text, HTML-unescaped text and re-serialized parsed JSON (decodes `@`-style escapes, walks nesting); SVG metadata and comments are text; names must be plain and clean; each named `MANIFEST.json` must list exactly its files with matching size and SHA-256 |
| Unsupported or unverifiable content refused | allowed suffixes `.json .md .html .csv .svg .txt`; strict UTF-8; no control characters; no symlinks, devices, FIFOs, hidden names; size, depth and count limits; scripts, event handlers, external references, `foreignObject`, iframes refused in HTML/SVG |
| Publish only after full approval | any problem raises `PublishRefused` before anything is written to the destination |
| Published = verified | the verified bytes are held in memory and written from memory; staging is never copied after verification; the written copy is re-hashed, its file set compared, and the published tree re-checked after the swap |
| No partial publication or race | the destination is replaced by directory renames: old complete tree, new complete tree, or (for an instant) none |
| Temporary cleanup | staging, the intermediate publication directory and the previous tree are removed in a `finally` block: success, failure or cancellation |
| No sensitive content in logs or errors | messages carry kinds, counts and positions; a suspicious file name becomes `<file N>`; a generation exception is reported by class only |
| Cleanup of infrastructure never blocked | `PublishRefused` is a recorded result; cleanup does not depend on publication |

The simulated campaign now produces its whole output tree in staging and publishes it through
`publish()` (no `rmtree` of the destination, no direct `write_report` into the public tree).
Tests (`tests/test_a21_hardening.py`, `SafePublish`, 18): generation failure, change after
verification (cannot reach the tree), tampering of the written copy, unverified file added,
unexpected, unsupported, hidden, symlinked and sensitively named files, sensitive SVG metadata,
encoded and nested values, active content, manifest mismatch, cancellation at two phases with the
previous report kept, failed republish keeping the previous report.

## 3. A201-F2: collector isolation and cancellation (`tools/s02b/isolation.py`)

Process isolation is the default for live collectors. Each runs in a forked child placed in **its
own process group** (set from both sides, so no signal can reach the parent's group).

| Requirement | Implementation |
|---|---|
| Campaign deadline | `Budget(deadline_s, cleanup_reserve_s)`; the reserve is never used by collection |
| Per-collector deadline | `Budget.window(timeout)` = min(collector timeout, time before the reserve) minus margin and grace, so the child is gone before the kit runner's own wait ends |
| Cleanup reserve | collection refused (`not_started`) when the window is 0 |
| Cancellation propagation | campaign `Budget.cancel` (an Event, settable from any thread) checked in the parent loop |
| Effective termination | SIGTERM to the group, grace, SIGKILL to the group; survivors (non-zombie group members, from `/proc`) counted |
| Subprocesses of the collector | in the same group, stopped with it; a collector that finishes has its group swept too |
| No retry after cancellation | the child's SIGTERM handler sets the API client's cancel event; the client checks it before every attempt and during backoff |
| Late results discarded | the result pipe is closed unread after a timeout or cancel |
| No partial publication | collectors return summaries only; publication is a separate, all-or-nothing step (§2) |
| No orphans | group swept; tests assert the grandchild is gone |
| Cleanup independent | a collector failure is a recorded result; cleanup runs from the kit runner's `run_cleanup` regardless |
| No broad kill | only `killpg` of the group this module created; never by name, never other processes or containers |

**Limit:** stopping a local process does not cancel a request the provider already received.
Collectors only read (GET, SELECT), so an orphaned remote read changes nothing, but it may still be
billed or appear in audit logs. A subprocess that deliberately leaves the group (`setsid`) would
escape; collectors do not start such subprocesses.

`LiveTransport` still refuses construction until G-14. Tests (`Isolation`, 10): blocked
collector, subprocess of a killed collector, subprocess left by a finished collector, cooperative
stop without SIGKILL, concurrent cancel from another thread, no retry after cancel, service
unavailable bounded inside the child, budget refusal near the reserve, and the kit runner never
abandoning a live child. The simulated campaign records a real-process drill (statuses only).

## 4. A201-F3: independent post-cleanup audit (`tools/s02b/post_cleanup.py`)

The evidence identity is deleted with the project, so it cannot verify cleanup. **All reads after
cleanup starts run as the owner (audit identity).** No new identity is created and no permission is
added: the owner already holds these reads as project owner and billing account administrator.

| Item | Decision |
|---|---|
| Responsible identity | the owner's user credentials on the owner's workstation; never the evidence SA, the watcher or automation |
| Methods and APIs | `projects.get` (Resource Manager), `projects.getBillingInfo` (Cloud Billing), `instances.list` (Cloud SQL Admin), `serviceAccounts.list` (IAM), `budgets.list` (Billing Budgets); M10 `entries.list` after the deletion request |
| Effective permissions | `resourcemanager.projects.get`, billing account access [verify], `cloudsql.instances.list`, `iam.serviceAccounts.list`, `billing.budgets.list`, `logging.logEntries.list` — all reads |
| Scope | the temporary project and the campaign budget on the billing account |
| Dependencies | the owner's login; the project still visible (DELETE_REQUESTED, up to 30 days [D]) |
| Collected before deletion | M03 configuration, M10 audit, M12 identities and keys, all through the evidence SA (export phase) |
| Verifiable after deletion | project state, billing link, campaign budget, Admin Activity entries (while readable); local watcher and credential state |
| Visibility limits | child APIs may refuse reads on a project pending deletion [H]; then children are `implied_by_project_deletion`, never "absent" |
| 403 / 401 | `unverifiable` |
| 404 | `absent` only for a child while its parent is visible; 404 on the project is `unverifiable` |
| Unavailability (429, 5xx, timeout, incomplete listing) | `unavailable` (retry within the window; never absence) |
| Billing unlink | `billingEnabled: false` read positively |
| Project state | `DELETE_REQUESTED` read positively |
| Resource deletion | instances and SAs listed empty, or implied by project deletion (recorded as such) |
| Temporary identities and budgets | campaign SAs gone; the campaign budget no longer listed |
| Watcher and credentials | local observations: watcher final status and exit; impersonation configuration and token cache removed |

`audit-complete` requires every check confirmed **and** an independent audit identity;
otherwise `audit-incomplete` with the open items; `audit-failed` when a residual is seen. The
simulated campaign ends `audit-incomplete` on purpose: instances and SAs are only implied by
project deletion (the simulated APIs refuse reads after deletion), while the M10 audit read as the
owner shows the instance deletion. Tests (`PostCleanupAudit`, 8).

## 5. PG-WAL-01: confirming the controlled stop (`tools/s02b/stop_confirm.py`)

`stop_new_activity` stays at 65 % of the disk, or earlier when another stop criterion fires (the
guard's retained-WAL and time-to-cleanup-line rules, unknown capacity). The guard stays
observe/simulate with `executed: false`. Stopping the campaign's **own write loop** is a
controlled, non-destructive action on the workload; dropping a replication slot and deleting the
instance are destructive actions on resources and remain gated.

**Writer identity:** our client sets `application_name = pdr-s02b-writer-<run id>` and records its
backend pid when it connects. A `pg_stat_activity` row is the writer only if both match; a
non-unique name is refused.

**Confirmed** only when, before the confirmation deadline (180 s [H]): the writer client process
exited; a successful `pg_stat_activity` read (SELECT only) shows no writer row; and the last two
fresh retained-WAL samples (age ≤ 300 s, at least 25 s apart) differ by ≤ 16 MiB (one segment).

| Situation | Result |
|---|---|
| all three criteria | `confirmed` → continue to export |
| writer gone but retained WAL keeps growing | `growing_without_writer` → escalate to early cleanup (another source: checkpoints, autovacuum, other sessions) |
| deadline passed with any criterion open | `unconfirmed` → escalate to early cleanup, subject to the campaign authorization |
| stale or missing samples | stability cannot be shown; not confirmed |
| activity read failed | session absence not shown; not confirmed |

Residual WAL is reported and **never assumed to fall**: it stays until the slot is consumed or
dropped (gated) or the instance is deleted.

### 5.1 Time budget for the stop path (hypothesis)

| Component | s | Basis |
|---|---|---|
| metric delay | 210 | [D] |
| detection interval | 60 | [D] |
| stop request to client exit | 60 | [H] |
| confirmation | 180 | [H] |
| **to a confirmed stop** | **510** | |
| evidence export | 360 | [P] |
| cleanup to instance deleted | 138 | [M] S-02 |

Acting at 65 % of a 10 GiB disk (6.5 GiB), with growth continuing until the stop is confirmed:

| Rate (GiB/h) | Basis | Ends at if confirmed | If the stop fails (early cleanup) |
|---|---|---|---|
| 4.05 | [M] S-02 C10 loop | 7.07 GiB | 7.23 GiB |
| 6.07 | [M] × 1.5 burst [H] | 7.36 GiB | 7.59 GiB |
| 8.1 | [H] planning rate | 7.65 GiB | 7.96 GiB |
| 12.15 | [H] × 1.5 burst | 8.22 GiB | 8.69 GiB |

Break-even rate if the stop fails: about 19.4 GiB/h [H]. These rows assume the guard sees the
65 % level on time; **65 % is a planning threshold, not a proven guarantee**. Metric unavailability
makes the guard report `stop_new_activity` at once (capacity unknown), so the writer is stopped
conservatively. Non-linear growth beyond the burst factor, or a delay longer than 210 s, reduces
the margin. The 18.8 min cleanup lead time (doc 38 §6) remains a hypothesis.

### 5.2 Emergency options compared (no emergency slot removal authorized)

| Criterion | A. Stop the load and delete the instance early | B. Controlled drop of the campaign-only slot |
|---|---|---|
| Effect on retained WAL | released only when the instance is deleted | released at once once the slot is dropped |
| Evidence loss | export may be cut short (only what fits before deletion); C13 not executed | C13 result consumed as an emergency (no clean C13 case); CDC state lost |
| CDC continuity | ends (instance gone) | ends for the slot (consumer must restart from a new snapshot) |
| Permissions | instance deletion (owner, already in cleanup) | slot owner or `postgres` (cloudsqlsuperuser) through the connector; drop is destructive SQL |
| Time impact | ~2.3 min to deletion [M] | seconds if the slot is inactive; refused if active (55006, never forced) |
| Safety | no new action type; cleanup path already proven in S-02 | a new destructive action under pressure; risk of dropping the wrong slot (mitigated by name check) |
| Recommendation | **default** | proposed only as a separately approved option in G-14 (doc 40 §13, item 8); not authorized |

## 6. M09 (approved in scope by the owner, A-21 §7)

CPU, memory and number of connections (Cloud SQL metrics through `timeSeries.list`), **lowest
priority**, read after M08. `collectors.m09_allowed()` skips it under time pressure (< 10 min of
collection time left), after a security failure, at guard `stop_new_activity` or later, and once
cleanup starts. No permission beyond M08 (`monitoring.timeSeries.list`, already in the nine-permission
role; tested). Incremental cost USD 0.000225 [E] (450 series at USD 0.50 per million; free allotment
not assumed). A skipped or failed M09 is `not_collected`, never zero, and does not invalidate the
main results. The matrix figure (0.0006) was aligned with the estimate script (0.000225).

## 7. Identities, APIs and permissions (definitive G-14 design)

Validation basis: A-21 could not re-read the public IAM pages (the web fetch tool was not
permitted in this session). Names are therefore classified from the references already recorded in
the repository (doc 34, `eef/providers/gcp/catalog.py`, `infra/iam/policy.json`) and marked
**[D, recorded]**; anything those references do not settle is **[verify]**: it needs an
authenticated check (e.g. `gcloud iam roles create --dry-run`-style validation, or
`queryTestablePermissions`) under G-14. No dry run was executed.

| Identity | Kind | Used for | Permissions | Status |
|---|---|---|---|---|
| Owner | user, interactive | project, APIs, budget, grants, cleanup, post-cleanup audit, billing reads | as project owner and billing administrator (not delegated) | existing |
| Evidence reader | keyless SA in the temporary project, impersonated by the owner | M01 (project, services), M03, M04, M08, M09, M10 before cleanup, M12 | custom role `pdrS02bEvidenceReader` (below) | proposed |
| Admin and client SAs | keyless SAs (doc 36 §6) | provisioning steps and connector probes | as doc 36 §6 | proposed (S-02 pattern) |
| Watcher | local process, owner's credentials, own session | deadlines, automatic cleanup | owner (no new identity) | existing pattern (`tools/s02/deadline.sh`) |
| Audit | owner (§4) | M13, M10 after deletion | owner reads | existing |

Custom role, project level (no organization, Q-03):

| Permission | Method | Status |
|---|---|---|
| `resourcemanager.projects.get` | projects.get | [D, recorded] |
| `serviceusage.services.list` | services.list | [D, recorded] |
| `cloudsql.instances.get` | instances.get; also operations.list | [D, recorded]; operations.list mapping [verify] |
| `cloudsql.instances.list` | instances.list | [D, recorded] |
| `cloudsql.users.list` | users.list | [D, recorded in infra/iam/policy.json] |
| `monitoring.timeSeries.list` | timeSeries.list (M08, M09) | [D, recorded] |
| `logging.logEntries.list` | entries.list (Admin Activity only) | [D, recorded]; Data Access would need `logging.privateLogEntries.list`, never granted |
| `iam.serviceAccounts.list` | serviceAccounts.list | [D, recorded] |
| `iam.serviceAccountKeys.list` | keys.list | [D, recorded] |
| all nine usable in a custom role | — | [verify] (custom-role support level) |
| impersonation | `roles/iam.serviceAccountTokenCreator` for the owner on the evidence SA only | [D, recorded]; restricted to that one SA |
| billing link read | getBillingInfo | owner only; exact permission [verify] |
| budgets read | `billing.budgets.list` | owner only; [verify] |

APIs to enable in the temporary project: `monitoring.googleapis.com`, `logging.googleapis.com`
(new), plus `sqladmin`, `iam`, `cloudresourcemanager`, `serviceusage` (S-02 set). Data Access logs
stay disabled. **No broad fallback is automatic:** if a name fails validation, the campaign stops
and the owner is asked for a specific change (the predefined-viewer alternative of doc 38 §5 is an
option to approve explicitly, not a fallback).

## 8. Definitive S-02B runbook

T0 = watcher start. Window 120 min including cleanup and audit; emergency end +150 (cleanup only,
an incident). All times are targets with hard deadlines in bold.

### 8.1 Preflight (before T0)
- G-14 approved; earlier costs reconciled (not before 2026-12-15T23:13Z) or explicitly waived.
- Suite green; DuckDB 1.5.6 suite green with 0 skips in the campaign venv (doc 38 §10.1).
- EEF-20 and safe publication in place (§2); isolation in place (§3).
- Isolated gcloud configuration for the campaign; no credentials in repository or chat.
- Writer `application_name` generated (`pdr-s02b-writer-<run id>`).

### 8.2 Setup (T0 to T0+10, **hard +12**)
1. Start the watcher (independent, §8.6).
2. Create the temporary project (label `campaign=s02b`, `ttl=2h`), link billing.
3. Create the budget **before** any instance (fail closed); alerts are notifications only.
4. Enable the APIs (§7). Create the keyless SAs, the custom role, the bindings, the owner's
   impersonation grant on the evidence SA only.
5. M01, M02 (owner and evidence identity). Permission names validated by first use; any refusal
   stops the campaign before provisioning (no broad fallback).

### 8.3 Provisioning (to **+25**)
6. Create the instance (S-02 configuration, doc 33 §8.1). One reprovision allowed if the first
   attempt fails before +20; never more than one (cost bound in the estimate); otherwise cleanup.
7. M12, M04, M03 after provisioning.

### 8.4 Cases (+25 to **+74**, no new case after +74)
| Window | Step |
|---|---|
| +25 to +35 | **C03** variants A, B, C; matrix of attributes and memberships (M05) |
| +35 to +55 | **WAL collection** (C10b): upstream workload with one stalled slot; guard every 30 s (M06, M08); M09 at lowest priority; stop the writer at `stop_new_activity` or at +55 at the latest |
| at the stop | **interruption** confirmed (§5): client exit, session absent, two stable fresh samples, within 180 s; otherwise escalate to early cleanup |
| +58 to +65 | **C13** (consumer stopped; drop as owner; verify) — the slot drop here is the case itself, not an emergency measure |
| +65 to +74 | **C12** (NOREPLICATION, then connector removal ×3, re-grant between) |

Order kept from doc 36: C03 first (creates users), C13 before C12 (slots dropped before access
is revoked), C12 last.

### 8.5 Export and cleanup (+74 to **+105**)
8. Collection cut-off at +74 (or earlier on escalation). M10 and M03 before cleanup.
9. **Safe export** (+74 to +80): summaries through EEF-20, report through `safe_publish`; a refusal
   is recorded and **does not delay cleanup**.
10. **Cleanup** starts by **+80** (planned) and the watcher runs it automatically at **+90**:
    instance, SAs, custom role, budget, project deletion as the final step (S-02 `cleanup.sh`
    pattern). Never blocked by collection, publication or a financial limit.

### 8.6 Independent watcher
Runs on the owner's workstation as its own process session (`setsid`), with the owner's
credentials, outside the agent session and without the evidence identity. It survives the agent
session ending. Markers: cleanup start +80, automatic cleanup +90, window +120, emergency end +150
(retry cleanup only, then alarm for manual action). Watcher loss for 5 min interrupts the
campaign (manual cleanup by the owner).

### 8.7 Independent audit and revocation (+105 to **+115**)
11. M13 and M10-after-deletion as the owner (§4): `audit-complete`, `audit-incomplete` (open items
    recorded; retried until +150) or `audit-failed` (incident).
12. Revoke temporary credentials: remove the campaign gcloud configuration and impersonation
    settings, clear cached tokens; the evidence identity is deleted with the project.
13. Watcher final state recorded; margin to +120.

### 8.8 Financial reconciliation (days later)
M14 by the owner in Cloud Billing Reports after the billing delay, per project, into the ledger
methodology (§9). Never zero; pending until read.

### 8.9 Criteria
**Success:** C03 passes for at least one variant (every denial 42501); C12 three repetitions each
measured or "not observed ≥ 300 s" with no infrastructure-only result; C13 passes; WAL rate [M]
over ≥ 10 min; guard levels fire at their thresholds (observe/simulate); writer stop confirmed;
required matrix entries collected before cleanup; report published through safe publication;
`audit-complete`; no residue.

**Failure:** a residual after cleanup (`audit-failed`); a credential exposure; a resource outside
the project; a case result contradicting its expectation with valid infrastructure.

**Inconclusive / partial:** a case blocked by infrastructure (`not_measured`); stop not confirmed
(escalated); `audit-incomplete`; publication refused (evidence kept private, run partial); missing
optional M09 (partial, never failed).

**Interrupt and go to cleanup** on: guard early cleanup; unconfirmed stop at its deadline; growth
without writer; credential exposure; resource outside the project; budget alert above 0.40 USD
equivalent; unexpected IAM change; more than one reprovision; watcher lost for 5 min; permission
validation failure.

## 9. FinOps (common AWS/GCP methodology)

`cost/ledger.json` gains `methodology` (field vocabulary and current figures) and
`manual_observations`. Recorded as observed by the owner on 2026-12-13 for usage on 2026-12-12,
from a console capture grouped by service (current-month period): Cloud Storage BRL 0.001562,
Cloud SQL BRL 0.000030, total BRL 0.001592 — **manual preliminary observation**, not attributed to
G-08, S-01 or S-02 (no per-project evidence), not a definitive cost, not converted (no rate
recorded), no file or hash (none exists locally), nothing inferred as zero from display rounding.

Preserved: global USD 50; earlier envelopes USD 2.67; S-02B proposed USD 0.50; exposure if
authorized USD 3.17; reserve USD 10 not authorized; S-02B worst case USD 0.245 [E], unchanged
after review: M09 was already in the worst case; the audit strategy adds only reads without a list
price (M13 bound raised from 4 to 10 calls, [P], never free). Pending [P]: API enablement, Resource
Manager / Service Usage / Cloud SQL Admin / IAM / Logging / Budgets reads (≤ 31 calls), budget
alerts, Auth Proxy egress (< 0.01 USD [E]). Reconciliation of earlier runs must happen before G-14
and after 2026-12-15T23:13Z; if still incomplete, the owner decides explicitly.

## 10. Engineering effort record (observed only)

| Item | Observation |
|---|---|
| Elapsed (git, local clock) | A-20 branch commits 18:58–19:20 (-03:00); PR #8 CI 22:20:36Z–22:21:50Z; owner merge 22:23:19Z; A-21 commits from 19:47 (-03:00) |
| CI wait (PR #8) | ci 74 s (python 34 s, terraform 69 s, checkov 37 s), images 9 s [M, GitHub run times] |
| Human intervention | owner briefs A-20, A-20.1, A-21 and the merge of PR #8; durations not observed, not recorded |
| Agent execution time | not measured; not recorded |
| Rework | A-20.1 findings F1–F3 implemented here; one A-21 commit fixed a matrix vocabulary regression caught by the existing test (`7d8222f`); two A-20 assertions adapted to the new audit verdicts |
| Architectural decisions | process groups for collectors; owner as audit identity (no new identity); publication from verified in-memory bytes; stop confirmation by name + pid + two samples; option A as emergency default |
| Failures found | report generation outside EEF-20 (F1); runner timeouts not cancelling clients (F2); post-cleanup reads on a deleted identity (F3); M09 cost figure mismatch (matrix vs estimate) |
| Reused | kit runner, contract, report and scanners (unchanged); EEF-20 sanitizer; API client; S-02 cleanup and watcher pattern |
| GCP-specific | Cloud SQL / Monitoring / Logging / IAM / Billing method map, custom role, DELETE_REQUESTED semantics, Auth Proxy |
| Dependencies and blocks | G-14; cost reconciliation after 2026-12-15T23:13Z; permission validation needs authentication; HAPI and generator blocks unchanged |

## 11. Decisions needed for authenticated S-02B

See doc 40 §20: G-14 itself; APIs; identities and the custom role; the M09 scope (approved
conceptually, A-21); the stop rule and who performs the stop; reconciliation or waiver of earlier
costs; emergency option B (slot drop) yes or no; acceptance of `audit-incomplete` as a non-failure
outcome when children are only implied by project deletion.
