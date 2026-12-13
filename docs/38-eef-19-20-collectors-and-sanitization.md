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
| CPU, memory, backends | M09 | Google API (optional) | not collected if not granted (simulated as 403) |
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
