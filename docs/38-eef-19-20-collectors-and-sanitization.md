# EEF-19 collectors and EEF-20 sanitization for S-02B (A-20, offline)

Status: **implemented offline**; nothing is authorized for a live run. No Google API was called,
no API enabled, no identity created, no permission granted, no billing read. G-14 stays pending.
All figures are labelled: [M] measured, [D] documented, [E] estimate, [H] hypothesis, [P] pending.

## 1. Baseline

- `main` at `94ffa0b` (PR #7, EEF-17). Kit `eef-kit-v1.0.0` unchanged (tar SHA-256
  `70718580dc69b2d28c3659f6094426a7eb27850d141d4e6fcf8534206805e7ad`; K1–K9 pass).
- Adapter `eef.providers.gcp` stays **1.0.1**. The new collectors live in `tools/s02b/`
  (campaign code of this repository), not in the adapter, and nothing in `eef/` changed. The
  governance (eef/GOVERNANCE.md §2) therefore calls for no adapter bump. If the collectors move
  into the adapter later, that would be adapter 1.1.0 (MINOR: new capability).
- The A-19.1 record (local commit `7e43caf`) is in this PR as `0e1150f` (cherry-pick, same content).

## 2. S-01 test failure (A-19.1 item 6): root cause and fix

| Item | Finding |
|---|---|
| Symptom | `test_credential_guard...test_http_log_is_redacted_before_disk_and_nothing_leaks`: the HTTP log file was not written |
| Reproduction | fails at `d3b731b` and `94ffa0b` with a minimal venv (DuckDB 1.5.6 only); passes at both with the same venv plus `pytz` |
| Root cause | `duckdb_logs()` returns a `TIMESTAMP WITH TIME ZONE`. Converting it to a Python object needs the optional module `pytz`. `tools/s01/client.py` caught the exception and returned silently, so no log was written. The earlier venv had `pytz`, the new one did not |
| Classification | a code defect (a silent failure path) exposed by an environment difference. It is not purely environmental, because the client hid the error |
| Fix (minimal, commit `1552a55`) | cast the timestamp to `VARCHAR` in SQL (no `pytz` needed); record any dump error class in `http_log.dump_errors`; the test asserts it is empty and that the log is not empty. The guard checks (redaction before disk, SQL refusal, scans) are unchanged |
| Verification | the suite passes with DuckDB 1.5.6, with and without `pytz` (scratch venvs, outside the repository; the AWS checkout was not used) |
| Blocker status | resolved by this PR; it stays an entry check for S-02B: the DuckDB suite must pass in the campaign venv (doc 36 §8) |

## 3. EEF-19 collectors (`tools/s02b/collectors.py`, `tools/s02b/api.py`)

Each matrix entry M01–M14 (`tools/s02b/collection_matrix.json`) has a collector. Results carry
`source_kind`, which keeps Google API evidence and PostgreSQL evidence apart: `gcp_api`,
`postgresql`, `manual` (owner reading) or `none` (deliberately not collected).

| Area | Collector | Source | Notes |
|---|---|---|---|
| Preflight, enabled APIs | M01 | Google API | project state and labels, billing link (owner), Service Usage (paginated) |
| Budget | M02 | Google API (owner) | budgets scoped to the project; incomplete listing labelled |
| Effective configuration, operational events | M03 | Google API | `instances.get` summary (for the kit's `cloud_sql` normalizer), `operations.list` events |
| Database users | M04 | Google API | names and types only |
| Identities and privileges | M05 | PostgreSQL | role attributes and recursive memberships (`privileges.py` SQL) |
| Slots, WAL, sizes | M06 | PostgreSQL | `wal_guard.READ_ONLY_QUERIES` |
| Health | M07 | PostgreSQL | `SELECT 1` |
| Disk used and quota | M08 | Google API | Monitoring; points deduplicated, sorted, age and freshness computed |
| CPU, memory, backends | M09 | Google API (optional) | the rehearsal injects a 403 to exercise the failure path; M09 needs no permission beyond M08 (§10.4) |
| Admin Activity audit | M10 | Google API | summarized (time, method, status, resource, principal); raw entries never kept; duplicates by `insertId` dropped; order restored |
| Data Access audit | M11 | none | always `not_collected`: not enabled, not recommended |
| Service accounts and keys | M12 | Google API | user-managed key count; a failed key listing gives `null`, never 0 |
| Post-cleanup inventory | M13 | Google API | positive evidence only: a 403/404 is `unverified`, never "absent" |
| Definitive cost | M14 | manual | `pending`, never 0 |
| Independent verification | `verify_actions` | Admin Activity | journal actions vs audit events (confirmed, not_confirmed, audit_shows_failure, unverifiable) |
| Failures and recovery | all | — | classified errors (`api.py` kinds) become `failures` in the CEC; collection continues |

### 3.1 Robustness (tested in `tests/test_s02b_collectors.py`)

| Concern | Behaviour |
|---|---|
| Pagination | `nextPageToken` followed; page limit 50 and item limit 5000 → `truncated`; a repeated token → `complete: false` |
| Timeouts | per attempt `min(policy timeout, time left)`; a slow server past the attempt timeout is an infrastructure error |
| Retries, backoff | at most 4 attempts, only for 429, 5xx, timeouts, connection errors and incomplete bodies; exponential from 0.5 s, cap 8 s, ±20 % jitter; Retry-After honoured up to the cap |
| 401 / 403 / 404 | never retried; kept as `authentication`, `authorization`, `not_found` |
| Incomplete responses | non-object body or a non-list item field → `incomplete` |
| Delayed metrics, no data | an empty window is `not_collected` with the reason, never 0; points older than 300 s are stale |
| Duplicates, out of order | metric points and audit entries deduplicated and sorted; counts recorded |
| Cancellation, deadline | checked before every attempt and during backoff; nothing waits past the collector deadline |
| Process isolation | the kit runner's `isolation="process"` terminates a hung collector within its budget (tested with real time) |
| Cleanup | collectors never raise into the runner; `Runner.run_cleanup` always runs the cleanup (tested with every collector failing) |
| Read only | the client refuses any HTTP method but GET; SQL statements are SELECTs (tested); `LiveTransport` refuses to be built (G-14) |

## 4. EEF-20 sanitization (`tools/security/evidence_sanitizer.py`)

`EvidenceSanitizer.persist()` is the only writer for S-02B evidence: sanitize → verify with
independent detectors (the repository `DETECT` rules, its own rules, and the kit's core sanitizer
with the GCP pack, read-only) → atomic write. Any residual, unsupported type, depth or size limit
raises `SanitizationError` and nothing is written. The pseudonym map is never written.

| Category | Treatment |
|---|---|
| Source IPs (globally routable IPv4/IPv6; `callerIp` and similar keys) | pseudonym `<ip-N>` |
| Operation names (project creation, service enablement, Cloud SQL, opaque `operations/` ids) | pseudonym `<operation-N>` |
| Random resource ids (UUID shape) | pseudonym `<resource-id-N>`; DuckLake synthetic `ducklake-<uuid>` names kept |
| IAM principals (user and service-account e-mails, `principalEmail`) | pseudonym `<principal-N>`, `<service-account-N>`; `example.com`, `.test`, `.invalid`, GitHub noreply kept |
| Tokens and credential fragments (OAuth, JWT, API key, HMAC id, GitHub, AWS key id, PEM, Bearer values, `password=`/`token=` assignments, known run secrets) | `<redacted-credential>` / `<redacted-secret>` |
| Secret-only keys (authorization, cookie, password, token, private_key, ...) | `<redacted>` |
| Sensitive URLs (signature, credential, token, key, code query parameters; `*.run.app`, Cloud Functions hosts) | `?<redacted-query>`, `<service-url>` |
| HTTP headers | values outside a short allowlist (content-type, date, retry-after, ...) → `<redacted-header>` |
| Metadata, error messages | the same text rules apply to every string |
| Encoded and nested data | JSON inside strings sanitized structurally; base64 blobs decoded and replaced when the content is sensitive |
| Project numbers, billing accounts, Cloud SQL connection names, local paths | fixed placeholders |
| Kept | numbers, booleans, null, timestamps, units, metric types, method names, status codes, regions, zones, private/reserved IPs, Google API hostnames, placeholders, SHA-1/SHA-256 digests |

Known over-redaction: a dotted version string that parses as a public IPv4 address (a kernel or
package version) becomes `<ip-N>`. This is safe and is why the IP rule applies to campaign
evidence, not to the whole repository (version strings in `docs/evidence/v0.3.0/images` and
`c1-local-benchmark.json` are false positives of the plain rule).

Regression (EEF-17): synthetic replicas of the five exposure shapes come out clean, and the
committed GCP campaign evidence (G-08, S-01, S-02, S-02B offline, EEF retro, S-02B fixtures) has
no finding (`tests/test_eef20_sanitizer.py`).

**Kit evolution (proposal only).** Structural sanitization, consistent pseudonyms and the
decode-and-verify step are provider-neutral. They could become part of a future official kit
version (1.1.0, MINOR: new optional capability, owner-approved release per eef/GOVERNANCE.md §6).
Kit 1.0.0 is not modified.

## 5. Evidence identity (proposal; `tools/s02b/identity.py`)

Keyless service account in the temporary project only, impersonated by the owner, deleted with the
project. No Owner/Editor, no keys, no `privateLogViewer`, no billing permission, no write.

| API (enablement) | Methods | Permission | Identity | Justification | Sensitivity |
|---|---|---|---|---|---|
| monitoring.googleapis.com (**new**) | `timeSeries.list` | `monitoring.timeSeries.list` | evidence SA | disk used and quota for PG-WAL-01 (M08), optional M09 | low |
| logging.googleapis.com (**new**) | `entries.list` | `logging.logEntries.list` | evidence SA | Admin Activity, independent action times (M10) | high in raw form; summaries only |
| sqladmin.googleapis.com | `instances.get`, `instances.list`, `operations.list`, `users.list` | `cloudsql.instances.get`, `cloudsql.instances.list`, `cloudsql.users.list` (`operations.list`: verify) | evidence SA | configuration, events, users, post-cleanup | low |
| iam.googleapis.com | `serviceAccounts.list`, `keys.list` | `iam.serviceAccounts.list`, `iam.serviceAccountKeys.list` | evidence SA | zero user-managed keys | moderate (e-mails pseudonymized) |
| cloudresourcemanager.googleapis.com | `projects.get` | `resourcemanager.projects.get` | evidence SA | project state | low |
| serviceusage.googleapis.com | `services.list` | `serviceusage.services.list` | evidence SA | enabled APIs | low |
| cloudbilling / billingbudgets | `getBillingInfo`, `budgets.list` | billing reads | **owner** | billing stays with the owner | moderate |

| Option | Pros | Cons |
|---|---|---|
| **Custom project-level role `pdrS02bEvidenceReader`** (9 permissions) — recommended | exactly what the collectors use; one binding; least privilege provable in the evidence | must be created and deleted (with the project); a permission name can change |
| Predefined viewers (`monitoring.viewer`, `logging.viewer`, `cloudsql.viewer`, `iam.serviceAccountViewer`, `browser`) — fallback | maintained by Google | many unused read permissions; five bindings |

Estimated cost of the identity itself: none listed [P]. Limitations: permission names marked
"verify" are confirmed in the G-14 dry run; Data Access logs stay disabled; no organization, so no
IAM Deny or organization policy compensates (Q-03).

## 6. PG-WAL-01 integration (`tools/s02b/wal_metrics.py`)

- `sample_from()` builds guard samples from M06 (PostgreSQL) and M08 (Monitoring), with metric
  age, collection interval (30 s in the rehearsal, 60 s in the matrix), availability delay,
  completeness, slot lag and the basis of each figure. Stale or missing Monitoring points are
  unknown (`None`), never zero and never the last good value; missing quota falls back to the
  configured disk size, labelled.
- Modes stay observe and simulate; every assessment has `executed: false`; no destructive action.
- **Safety time budget review** [H]: lead time = metric delay 210 s [D] + interval 60 s [D] +
  stopping the writer 60 s [H] + evidence export 360 s [P] + cleanup to instance deletion 138 s
  [M] + margin 300 s [H] = **18.8 min**. Starting cleanup does not stop WAL growth. The 20 min
  time threshold covers the lead time. At 4.05 GiB/h [M, one loop] acting at the 80 % line ends at
  9.27 GiB (fits in 10 GiB). At the planning rate 8.1 GiB/h [H] it ends at 10.54 GiB: **it does
  not fit**. Finding: the writer must stop at `stop_new_activity` (65 %, ends at 9.04 GiB), not at
  the cleanup line. The runbook now says so (doc 36 §8).

## 7. Simulated S-02B campaign (`tools/s02b/campaign_sim.py`)

Output: `docs/evidence/s02b-offline/simulated-campaign/` (deterministic, regenerated by the test
suite and compared byte for byte). Every value is invented and `simulated`.

- 13 checkpoints on the kit runner (fake clock, cleanup reserve 15 min); lease and
  failure-recovery `not_applicable`, financial reconciliation `pending`.
- Injected failures, all recorded: 503 on billing (retried), 429 with Retry-After (retried), a slow
  answer past the attempt timeout (retried), an empty Monitoring window (two reads not collected,
  never zero), a duplicate point, a repeated audit page token (listing incomplete), 403 on
  optional metrics (M09 not collected), a PostgreSQL timeout (one slot read failed), 404 on
  `instances.list` after deletion (M13 `unverified`, not "absent").
- Guard: ALERT then `stop_new_activity` from the invented 7 GiB/h rate; nothing executed.
- Independent verification: instance creation, C12 role removal and deletion confirmed against the
  simulated audit.
- Sanitization: every file written through EEF-20; run-time synthetic sensitive values (public
  caller IP, principals, budget and operation ids, a token) are absent from every file (tested).
- CEC valid; report, manifest and charts generated; K1–K9 pass; `eef scan` 0 findings.

## 8. FinOps (`tools/s02b/estimate.py`) [E], gross list prices

| Item | Value |
|---|---|
| Worst case with reprovision, including M08 and optional M09 reads | USD 0.245 [E] (was 0.2448) |
| M08 Monitoring reads (300 series) | USD 0.00015 [E] |
| M09 optional reads (450 series) | USD 0.000225 [E] |
| Other API reads (≤ 25 calls: Resource Manager, Service Usage, Cloud SQL Admin, IAM, Logging) | no list price found [P]; not itemized, never zero |
| Admin Activity storage and queries | `null` [D: no charge listed]; never zero |
| Data Access logs | not enabled |
| Proposed envelope | USD 0.50 (proposal, **not authorized**); window 2 h; reserve not authorized |
| Experiment cap | USD 50 cumulative; cleanup never depends on budget |
| Earlier costs (G-08, S-01, S-02) | pending, not before 2026-12-15T23:13Z; never zero |

## 9. Decisions for the owner

1. G-14 for S-02B, with: monitoring and logging APIs, the evidence identity (custom role
   recommended, predefined fallback), the USD 0.50 envelope and the 2 h window.
2. Whether M09 (optional metrics) is granted.
3. Whether the EEF-20 capabilities are proposed for a future kit 1.1.0.

## 10. A-20.1 acceptance review (2026-12-13, on the integrated tree)

PR #8 was squash-merged by the owner as `d468ed87ef86ea894dd9372b8d41154889d035c6` (22:23:19Z),
before the A-20.1 brief arrived; its tree equals the reviewed head `42a0664`. The review below
ran on `main` at `d468ed8`.

### 10.1 S-01 fix (`1552a55`)

- Root cause shown both ways: minimal DuckDB 1.5.6 venv fails at `d3b731b` and `94ffa0b`, the same
  venv plus `pytz` passes; after the fix both pass (737 tests, 0 skips, 1 expected failure).
- `CAST(timestamp AS VARCHAR)` keeps the full timestamp text with its offset; no field is dropped.
- A dump failure records only the exception class in `http_log.dump_errors` (no message, no token);
  the test asserts the list is empty and the log non-empty. No silent path remains in `dump_log`.
- Guard controls unchanged (SQL refusal, redaction before disk, scans).
- **Entry criterion for S-02B:** the DuckDB 1.5.6 suite passes in the campaign venv, with 0 skips.

### 10.2 EEF-19 and EEF-20 acceptance

Accepted for offline use. Confirmed: read-only client (GET only; SELECT-only SQL), pagination and
retry limits, per-client deadlines, cancellation, error classes, unknown never zero, failed
inventory never "absent", `source_kind` and status separate live, simulated, manual and
not-collected evidence, cleanup independent of collection, `LiveTransport` refused until G-14.
EEF-20: sanitization before persistence; atomic write via a same-directory temporary file removed
on any exception (an interrupted process could leave only an already-verified temporary file);
exceptions and logs carry kinds and counts, never values; independent verification including the
kit's own sanitizer (an import failure refuses the write); pseudonyms are per-run counters in
first-seen order, not hashes, so they cannot be reversed by enumeration or hashing; the map is
never written; metrics and provenance preserved. Adversarial and EEF-17 regression tests pass.

Findings to fix in the next code PR, **before any authenticated use** (not blocking offline). **Implemented offline in A-21** (doc 39 §2–§4):

| Id | Finding | Required change |
|---|---|---|
| A201-F1 | The report directory of the simulated campaign is generated by the kit's `write_report` from the already sanitized `cec.json`, outside `persist()`; the committed files are scanned by the tests, but a live run has no post-generation EEF-20 check | verify every generated report file with `EvidenceSanitizer.findings()` and remove the report on any finding (fail safe) |
| A201-F2 | Runner timeouts do not set the API client's cancel event; the client deadline (60 s) is shorter than the collector timeout (90 s), so calls stop in time, but an abandoned thread keeps running until its own deadline | pass the runner's cancellation to the client, or run live collectors with `isolation="process"` |
| A201-F3 | `METHODS` maps M13 and post-deletion M10 reads to the evidence identity, but that identity is deleted in cleanup; those reads must run as the owner. Logs of a project in DELETE_REQUESTED may be unreadable [H] | map post-cleanup reads to the owner; treat an unreadable audit after deletion as `unverifiable` (already the verifier's behaviour) |

Permission matrix: the nine-permission custom role stays the preferred proposal, subject to
confirming names, scopes and methods in a dry run (`operations.list` → `cloudsql.instances.get`
is marked "verify"). Nothing is granted.

### 10.3 PG-WAL-01 review

The 18.8 min lead time is a **hypothesis**, not a measurement, and 65 % is not a proven guarantee
against saturation: it fits only under the rates assumed (4.05 GiB/h [M, one loop], 8.1 GiB/h [H]).

| Element | Review |
|---|---|
| Metric delay and age | up to ~210 s [D]; points older than 300 s are stale and passed as unknown |
| Detection time | delay + one 60 s read interval ≈ 4.5 min worst case [D/H] |
| Stopping the load | the experimental write loop is cancelled by the operator (statement cancel or process stop of our own client) — a **controlled, non-destructive** action on the workload, distinct from destructive operations on resources (dropping a slot, deleting the instance), which stay gated |
| Confirming the stop | required in the runbook: the writer session is gone from `pg_stat_activity`, its client exited, and retained WAL is flat over at least two consecutive samples; until all three hold, the stop is unconfirmed [to implement with A201-F1..F3] |
| Residual WAL after the stop | retained WAL does not shrink: it stays until the slot is consumed or dropped (gated, C13 procedure) or the instance is deleted; disk use stays at its level |
| Export time | 6 min [P]; growth continues during export unless the writer is stopped first |
| Cleanup time | 2.3 min to instance deletion [M, S-02] |
| If the stop fails | escalate to early cleanup immediately (export only what fits); instance deletion is the backstop; the watcher's deadline still applies |
| If metrics are unavailable | the guard reports `stop_new_activity` (capacity unknown); time thresholds cannot be computed; the writer is stopped conservatively |

The guard stays observe/simulate with `executed: false`. No authenticated operation is authorized.

### 10.4 M09 recommendation (decision at the G-14 review; not approved or enabled)

| Item | Recommendation |
|---|---|
| Metrics | `cloudsql.googleapis.com/database/cpu/utilization`, `database/memory/utilization`, `database/postgresql/num_backends` |
| Purpose | context only: whether the WAL rate (C10b) or the C12 probe results coincide with resource saturation or connection pressure; not an acceptance criterion |
| Source | Cloud Monitoring `timeSeries.list`, same API as M08 |
| Additional APIs and permissions | none beyond M08 (`monitoring.googleapis.com`, `monitoring.timeSeries.list`) |
| Frequency | once per minute, after the M08 read, so the guard input never waits |
| Incremental cost | 450 series ≈ USD 0.000225 [E]; free allotment not assumed |
| Sensitivity | low (aggregate metrics, no identifiers beyond the placeholder instance) |
| Time impact | up to 3 more reads per minute, each bounded by the 10 s attempt timeout and the collector deadline; droppable first under time pressure |
| Not collecting | results stay valid; those metrics are `not_collected` (never zero); interpretation of anomalies loses context |
| Recommendation | collect, at the lowest priority, since it adds no permission and negligible cost |

### 10.5 FinOps review

USD 0.245 [E] is the worst case at gross list prices (instance with reprovision up to 210 min, M08
and M09 reads). Components with **unknown price** [P], never read as free: API enablement of
monitoring and logging; Resource Manager, Service Usage, Cloud SQL Admin, IAM and Logging reads
(≤ 25 calls); budget creation and alerts; Auth Proxy egress (under USD 0.01 [E], not itemized).
Admin Activity storage and queries: no charge listed [D], kept `null`. Preserved: USD 0.50 proposed
envelope, 2 h window, USD 50 cumulative cap, no reserve authorized, cleanup independent of budget,
earlier costs pending (not before 2026-12-15T23:13Z). No billing query was made.

### 10.6 Next activity: pre-G-14 operational review (not started)

Scope: definitive S-02B runbook; permissions and APIs (dry-run confirmation of names); M09
decision; PG-WAL-01 time budget and stop confirmation; financial limits; independent watcher;
sanitization (A201-F1); evidence collection (A201-F2, F3); cleanup and audit; success, interruption
and inconclusive criteria.

Decisions the owner needs for an authenticated S-02B:
1. G-14 itself (campaign, temporary project, window 2 h, envelope USD 0.50).
2. Enabling monitoring.googleapis.com and logging.googleapis.com in the temporary project.
3. The keyless evidence identity and the custom role (or the predefined fallback), plus the owner's
   impersonation grant on it.
4. M09 collection (recommended, lowest priority).
5. The PG-WAL-01 stop rule at `stop_new_activity` and who performs the controlled stop.
6. Whether earlier costs must be reconciled first (after 2026-12-15T23:13Z) or are waived.
7. A code PR for A201-F1..F3 and the stop-confirmation check before the campaign.
8. Whether dropping a slot (C13 procedure) may be used as an emergency measure, or only instance deletion.
