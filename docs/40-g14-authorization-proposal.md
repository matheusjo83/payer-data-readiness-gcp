# G-14 authorization proposal: authenticated S-02B campaign (A-21 §13)

Status: proposal, not authorized.

**Update 2026-12-30:** [doc 108](108-s02b-offline-review.md) corrects the time of C12, the watcher, the cleanup, the estimate and the entry conditions. Where they differ, doc 108 applies. Changes to the proposal: label `pdr-spike=s02b`; Auth Proxy 2.28.4; no container; stopper in the cloud as an option (one more API, identity and role); two rounds as the minimum of C12; worst case USD 0.302, or 0.393 with 30 %.

**Proposal only. G-14 is not authorized and nothing here has been executed.** The owner approves,
changes or rejects each item. Operational detail: doc 39 (runbook §8). Labels: [M] measured,
[D] documented, [E] estimate, [H] hypothesis, [P] pending.

## 1. Exact scope
One authenticated S-02B campaign: C03 (least-privilege CDC user variants A, B, C), WAL collection
with PG-WAL-01 in observe/simulate (C10b), C13 (slot removal case), C12 (connector revocation ×3),
EEF evidence through the EEF-19 collectors with EEF-20 sanitization and safe publication, cleanup,
independent audit. Nothing else: no S-03, bootstrap, WIF, C1, v0.5.0, HAPI or generator work.

## 2. Temporary project
A new dedicated project, labels `campaign=s02b`, `ttl=2h`, no organization (Q-03), linked to the
existing billing account for the window only; deleted at the end. Never "My First Project".

## 3. Region
`us-central1`, zonal (S-02 configuration; prices in `cost/prices.us-central1.json`).

## 4. APIs
New: `monitoring.googleapis.com`, `logging.googleapis.com`. Already in the S-02 set:
`sqladmin`, `iam`, `cloudresourcemanager`, `serviceusage`. Data Access audit logs stay disabled.

## 5. Resources
One Cloud SQL instance (PostgreSQL 16, Enterprise, db-custom-1-3840, 10 GiB SSD, auto-increase
off, backups and PITR off, `cloudsql.logical_decoding=on`, public IP with no authorized networks,
connector enforcement required, encrypted-only); one budget on the project; keyless SAs (§6); one
project-level custom role; the local Auth Proxy (pinned) and a local PostgreSQL helper container as
in S-02.

## 6. Identities
Owner (existing, interactive; also the post-cleanup audit identity and the watcher's credentials);
keyless evidence-reader SA impersonated by the owner; admin and client SAs as doc 36 §6. No keys of
any kind. No identity outside the temporary project.

## 7. Permissions
Custom role `pdrS02bEvidenceReader` with nine read permissions (doc 39 §7) bound to the evidence
SA; `roles/iam.serviceAccountTokenCreator` for the owner on that SA only; admin and client SA roles
as doc 36 §6. Names marked [verify] are validated at first use; a refusal stops the campaign and
any widening comes back for specific approval (no automatic broad fallback). Never Owner or Editor
for automation, never privateLogViewer, never billing permissions for SAs.

## 8. Financial envelope
USD 0.50 (proposed). Worst case USD 0.245 [E] (0.3185 with 30 % contingency; nominal margin
0.1815; doc 39 §13.3) at gross list prices with one reprovision and M08 +
M09 reads; items without a list price are pending, never free. Global cap USD 50 cumulative;
exposure if approved USD 3.17; reserve USD 10 not authorized. Budget alerts are notifications, not
caps. A financial limit never stops cleanup.

## 9. Duration
Operational deadline +120 from T0 (watcher start), cleanup and audit included: experimental
activity ends at +74; export to +80; planned cleanup +80; **escalation deadline** +90 (watcher
starts cleanup); audit to +115; 5 min margin. +120 to +150 is a cleanup-only extension recorded as
an incident; +150 ends the watcher's automatic retries, not the cleanup, which continues manually
until the audit shows removal. Nothing experimental is ever authorized after +74 (doc 39 §12.5).

## 10. Watcher
Local process (`setsid`) with the owner's credentials: independent of the agent session and of
the temporary identity, **but not of the owner's workstation**. Suspension, reboot, power loss and
watcher crash are not covered; connectivity loss and credential expiry only partly (doc 39 §12.6).
Deadlines as §9; cleanup automatically at +90, retries until +150; loss for 5 min interrupts the
campaign.

## 11. Reprovisioning limit
At most one reprovision, only if the first attempt fails before +20; otherwise cleanup.

## 12. Controlled interruption
The campaign's own writer is stopped at guard `stop_new_activity` (65 % of disk or another stop
criterion) or at +55 at the latest, and the stop is confirmed (doc 39 §5): client exit, session
absent by name and pid, two fresh stable samples within 180 s. Unconfirmed or growth without the
writer: escalate to early cleanup. This is a non-destructive action on the workload.

## 13. Destructive operations strictly needed
1. C03/C12 test setup and teardown inside the instance (users, grants), as designed.
2. C13 slot drop **as the case** (inactive slot only, by name; never forced; 55006 recorded).
3. C12 connector role removal (and re-grant between repetitions).
4. Cleanup: instance deletion, SA and custom role deletion, budget deletion, billing unlink,
   project deletion.
5. Watcher automatic cleanup at +90 (same steps).
6. Early cleanup on escalation (same steps, earlier).
7. Local: removal of the campaign gcloud configuration, impersonation settings and token cache.
8. Emergency slot drop (option B): **not authorized** by the owner (A-21.1 §5). Option A (stop
   the load and delete the instance early) is the emergency strategy. The C13 slot drop (item 2)
   is a functional case, distinct from any emergency measure.

## 14. Emergency strategy
Order: stop the writer → confirm → if unconfirmed or growing, early cleanup (export only what
fits) → instance deletion as the backstop → watcher retries until +150 → manual action by the
owner with an incident record. Credential exposure: stop, cleanup, revoke, incident (doc 31
process).

## 15. Mandatory evidence
Required matrix entries M01–M08, M10 (before and after deletion), M12, M13; stop confirmation
record; PG-WAL-01 assessments (executed false); EEF document pdr.cec/1.0 with the 13 checkpoints;
report published through safe publication; sanitization report (counts only); M14 pending until
the owner reads billing. M09 optional at lowest priority; M11 not collected by design.

## 16. Cleanup
S-02 pattern (`cleanup.sh`), project deletion last, independent of every limit, never blocked by
collection, publication or budget.

## 17. Audit
Independent, as the owner (doc 39 §4): project DELETE_REQUESTED, billing disabled, instances and
SAs absent (or implied by project deletion), campaign budget absent, watcher stopped, temporary
credentials revoked. Result `audit-complete`, `audit-incomplete` (retry until +150; open items
recorded) or `audit-failed` (incident).

## 18. Closing criteria
Closed when cleanup finished, the audit result recorded, credentials revoked, the watcher's final
state recorded, evidence published (or its refusal recorded) and the cost entry left pending for
the owner's reading. Success, failure and inconclusive criteria: doc 39 §8.9.

## 19. Residual risks
- 65 % is a planning threshold, not a proven bound; faster or non-linear WAL growth, or metric
  delays beyond 210 s, reduce the margin (doc 39 §5.1).
- Child APIs may refuse reads on a project pending deletion, so `audit-incomplete` is a likely
  honest outcome [H].
- A local process stop does not cancel a remote request already received (reads only).
- Permission names marked [verify] may fail at first use, ending the campaign early.
- Earlier costs remain pending until after 2026-12-15T23:13Z; the console observation of
  2026-12-12 is preliminary and unattributed.
- The watcher depends on the owner's workstation: suspension, reboot, power loss or a watcher crash
  leave cleanup to the owner (doc 39 §12.6); the TTL label is informative only; no organization
  policy exists.
- A cleanup that runs past +150 continues manually; each further instance hour is about USD 0.07
  [E] (doc 39 §12.5).

## 20. Decisions required from the owner (revised in A-21.1)
1. Approve G-14 for this scope, project, region and operational deadline (§9).
2. Approve enabling monitoring and logging in the temporary project.
3. Approve the identities, the custom role and the impersonation grant (the predefined alternative
   only by explicit choice; never an automatic fallback).
4. Approve the minimal permission validation before provisioning (doc 39 §12.7) as the first
   authenticated step.
5. Confirm M09 at lowest priority (approved conceptually in A-21).
6. Approve the stop rule and name who performs and confirms the stop.
7. **Watcher:** accept the workstation dependence with the manual mitigations, or require one
   first (doc 39 §12.6). Mandatory before G-14.
8. Reconcile earlier costs after 2026-12-15T23:13Z, or waive explicitly.
9. Approve the envelope USD 0.50 and the reprovisioning limit; no financial extension.
10. Already decided: `audit-incomplete` accepted as a possible result under the conditions of
    A-21.1 §4 (doc 39 §12.3); option B not authorized.
