# 33. A-11 reviews and plans

Status: 2026-12-11/12. Offline except where a section says otherwise. Labels: [M] measured,
[L] local test, [S] simulation or mock, [D] documentation, [E] estimate at gross list prices,
[H] hypothesis, [P] pending.

## 1. Token renewal review (A-11 §6; `runtime/pdr_step/credentials.py`)

**Finding fixed.** Clock skew was counted twice: once in the required life and once on the
token's side. A fresh 3 600 s token therefore covered only 3 165 s, while the "too long" refusal
started at 3 225 s. Statements between those two values failed as "renewal failed" instead of
"split the statement".

**Margins are cumulative.** Margin 300 s, skew 60 s and latency 15 s are added. The skew is
applied once, to the token side (`exp − skew − now`). A freshly issued token therefore covers
**3 225 s** (`Policy.max_statement_s`). The nominal 3 600 s is never the limit.

| Rule | Test |
|---|---|
| Estimate × attempts ≤ 3 225 s, otherwise refused before any renewal | 3 224 and 3 225 s accepted; 3 226 refused; 1 700 s × 2 attempts refused |
| Duration unknown (`None`): refused; split into bounded, idempotent parts | `test_unpredictable_duration_is_refused` |
| A token issued earlier is renewed when its remaining life is short | `test_token_issued_earlier_is_renewed` |
| A source returning a shorter life than expected (1 800 s) limits the statement to 1 425 s | `test_token_with_shorter_life_than_expected` |
| Slow renewal is judged on the token's life **after** it returns | `test_slow_renewal_is_judged_after_it_returns` |
| Clock difference within the skew bound: renewal at the exact boundary | `test_divergent_clock_inside_the_skew_bound` |
| A statement longer than its estimate: the overrun is recorded | `test_overrun_is_recorded_not_hidden` |
| Overrun into expiry: 401; a non-idempotent statement is not retried | `test_overrun_into_expiry_...` |
| Commit failure, ambiguous outcome, renewal after a 401, second 401, 403 | the A-10 tests, kept |

An estimate is a bound the caller commits to; it does **not** guarantee completion before expiry.
A statement that runs past it meets an expired token and is handled as a 401. Tests: 23 [S].

## 2. Credential guard review (A-11 §7)

| Bypass attempted | Result now |
|---|---|
| Case variants (`CaLl EnAbLe_LoGgInG('http')`) | refused (SQL normalized) |
| SQL comments inside the name or between tokens | refused (comments removed before matching) |
| Quoted identifiers, several statements | refused |
| Alternative settings (`enable_logging()` without arguments, `logging_level`, `enabled_log_types`, `logging_storage`, `PRAGMA enable_logging`) | refused (fail closed: a literal naming them is refused too) |
| Token in upper case, percent-encoded, base64 (standard and URL-safe, at the three byte alignments) | found and redacted |
| Failure before the guard exists (malformed program on stdin) | only the exception class is printed (`_entry`), exit 4 |
| Pieces shorter than 12 characters | **not** recognised: documented limit (`test_known_limit_short_pieces_are_not_recognised`) |
| Encodings other than the above (hex, compression, encryption) | not recognised [limit] |
| Library messages | every step error goes through `redact` before it leaves the process |

What is kept: HTTP logging off by default; redaction and re-verification before persistence
(mode 600); stdout, stderr, exceptions; temporary files, dumps, `.gz`; argv and environment via
`/proc`; tokens on stdin. Fragment detection lowers the risk; it is not a guarantee of
non-exposure. Detailed HTTP logging stays off in authenticated environments unless specifically
authorized after a demonstration. 17 guard tests [S], 3 client tests with a local HTTP server [L].

## 3. Multipart cleanup review (A-11 §9)

- **Completion verdict.** `Report.complete` is true only when no upload is active, failed or
  deferred **and** the re-listing is empty. Reaching the 500-abort limit is never complete.
  Cleanup keeps the bucket unless the report says `complete: True`; an error or a missing
  verdict also keeps it.
- **Larger volumes.** Each run aborts up to 500 and re-lists; cleanup runs again until a run is
  complete. A test drains 10 uploads with a limit of 4 in 3 runs.
- **Kept as reviewed:** prefix scope, protected prefixes, liveness age (runtime + 120 s), intent
  before each abort, pagination, 404 as done, 429/5xx retries, 403 recorded, final re-listing,
  watchdog report-only.
- **H1 stays a hypothesis.** The `ducklake_delete_orphaned_files` 400 may be due to a missing
  `Content-MD5` header. No spike will confirm it in this stage.

**Storage-cost estimate.** Inputs:

- Price: Cloud Storage Standard, us-central1, USD 0.020/GiB-month (`gcs_standard_gib_hour`
  2.7397e-5, price list read 2026-12-11) [E].
- Parts of an incomplete multipart upload are billed as stored data until aborted [D].
- Requests: listing is one request per 1 000 uploads; each abort is one request, priced
  conservatively as class A (USD 0.005/1 000) [E/P].

The count of uploads alone does not determine storage cost: what is stored is parts × part size.

| Uploads | Parts/upload | MiB/part | Stored GiB | 24 h USD | 30 days USD | Requests USD |
|---|---|---|---|---|---|---|
| 48 | 0 | — | 0 | 0 | 0 | 0.0002 |
| 48 | 1 | 5 | 0.23 | 0.0002 | 0.0046 | 0.0002 |
| 1 000 | 1 | 5 | 4.9 | 0.0032 | 0.096 | 0.005 |
| 1 000 | 1 | 32 | 31 | 0.021 | 0.62 | 0.005 |
| 10 000 | 1 | 32 | 313 | 0.21 | 6.16 | 0.05 |
| 10 000 | 10 | 10 | 977 | 0.64 | 19.26 | 0.05 |
| 100 000 | 1 | 5 | 488 | 0.32 | 9.63 | 0.50 |
| 100 000 | 10 | 10 | 9 766 | 6.42 | **192.64** | 0.50 |

**On the USD 192.** It is the extreme row: 100 000 uploads, 10 parts each of 10 MiB, left for
30 days. It is arithmetic, not a forecast.

- S-01's 48 uploads came from small files. Their part count was not measured [P]; DuckDB starts
  the upload before it knows the size [M].
- Sensitivity: cost is linear in parts × size × time.
- Request cost does not depend on part size.

## 4. Multiset equivalence (A-11 §10; `tools/images/dataset_equivalence.py`)

The comparison uses Counter subtraction, so multiplicity is kept; it is never a set or DISTINCT.
Two levels are kept apart:

- **binary:** raw lines;
- **semantic:** canonical JSON. Key order is ignored; types count; null ≠ absent; array order counts.

10 tests [S]:

- the mandatory case: `[X, X, Y]` vs `[X, Y, Y]` is **not** equivalent, with the same size and
  the same distinct set;
- duplicates in another order are equivalent;
- missing and additional records;
- value, type, null and array-order differences;
- semantic vs binary;
- unparseable lines fail.

The 609 078-record evidence (24 files, 3 runs, 0 duplicates) is unchanged.

## 5. Inventory coverage matrix (A-11 §11)

The fail-closed rule is kept: a service not listed is a gap, and an inventory with a gap is
never complete. Cleanup and audit never treat a gap as "nothing there".

| Service (doc 10 §4) | In the architecture for | Coverage | Permission (list) | Pagination | Async delete | Limitation |
|---|---|---|---|---|---|---|
| sql.instances | C1, **S-02** | covered | `cloudsql.instances.list` | `pageToken` | operation (no precondition) | delete has no etag: residual race window (§8.4) |
| sql.backups | C1, **S-02** | covered (per instance) | `cloudsql.backupRuns.list` | `pageToken` | — | owned through the instance only |
| sql.operations | C1, **S-02** | covered (per instance, not DONE kept) | `cloudsql.instances.get` | `pageToken` | — | — |
| run.services | C1, S-03 | covered | `run.services.list` | `pageToken` | LRO; `etag` precondition | — |
| run.jobs | C1 | covered | `run.jobs.list` | `pageToken` | LRO; `etag` | — |
| storage.buckets | all | covered | `storage.buckets.list` | `pageToken` | `ifMetagenerationMatch` | multipart uploads listed separately (`multipart.py`) |
| secretmanager.secrets | C1 | covered | `secretmanager.secrets.list` | `pageToken` | `etag` | — |
| compute.instances | (none planned) | **partial** (zone `-a` only) | `compute.instances.list` | `pageToken` | operation, no precondition | other zones not listed: gap unless aggregated list is added |
| run.executions, workflows.*, scheduler.jobs, storage.softDeletedObjects, compute.networks/subnetworks/addresses/firewalls/disks, servicenetworking.connections, logging.sinks, monitoring.alertPolicies | C1 | **not covered** | — | — | — | recorded as `failed: no adapter` → inventory incomplete |
| S-02 extras: project IAM, service accounts, budget, billing state | S-02 | covered by `tools/s02/spike.py inventory` (gcloud, read-only) | resourcemanager, iam, billing viewer | — | — | spike-only tool |

**Completeness criterion.** Every audited service is listed with no error and no page limit
reached. For S-02, the spike inventory covers project, instances, operations, backups, service
accounts, user-managed keys and billing.

## 6. HAPI security work (A-11 §5)

### 6.1 Candidate rc2 (`runtime/images/hapi-derived/Dockerfile.rc2`)

The candidate starts from the pinned upstream image (`hapiproject/hapi:v8.12.0-2@sha256:0ff86aac…`)
and changes exactly three things:

- libbrotli1 → 1.1.0-2+deb13u1;
- `/app/opentelemetry-javaagent.jar` removed;
- `tomcat-embed-{core,el,websocket}` 10.1.59 → 10.1.63 inside `main.war`. Same 10.1 line; jars
  pinned by SHA-256 and verified against Maven Central SHA-512 and the Apache PGP signature
  (key 3262A061…A53CA458).

The final stage is `FROM scratch` with the edited root filesystem, so the removed jar is absent,
not hidden under an upper layer.

Checks [M]:

- **Filesystem diff against upstream:** only those files differ; owners and modes are equal.
- **WAR diff:** only the three jars and `WEB-INF/classpath.idx`; entry order unchanged.

| Image | Critical | High | Medium | Low | New findings vs upstream |
|---|---|---|---|---|---|
| upstream v8.12.0-2 | 11 | 68 | 55 | 18 | — |
| rc1 (Tomcat 10.1.62) | 3 | 53 | 50 | 17 | **CVE-2026-133325** (Tomcat 10.1.62 only) |
| **rc2** (Tomcat 10.1.63) | **2** | 53 | 50 | 17 | **none** at any severity |

Grype 0.122.1, DB built 2026-12-11T06:24Z; Syft 1.57.2 SBOMs. rc2 removes 9 Criticals and 15
Highs. rc1 is kept as a finding: a patch release can add a vulnerability, and every candidate is
re-scanned.

### 6.2 OpenTelemetry agent (removed physically)

| Topic | Finding |
|---|---|
| Dependencies | none: the agent is a standalone jar in `/app`; the WAR carries its own `opentelemetry-api`/`context`/`common` libraries (not flagged), untouched |
| Start scripts, config | distroless image, no scripts; entrypoint has no `-javaagent`; image sets no `JAVA_TOOL_OPTIONS` [M: config inspection] |
| Observability | none lost now; tracing later would use a separately pinned agent ≥ 2.26.1 or Spring/Micrometer, under review |
| Licence | Apache-2.0; removing a file needs no notice change |
| Functional impact | none expected (never loaded); regression below |
| Classification | the finding is **removed** from rc2 (component absent), not "fixed" in upstream; upstream still ships 2.24.0 |

### 6.3 Tomcat (7 Criticals in 10.1.59, plus the one found in 10.1.62)

| CVE | Component | CVSS | Fixed in (10.1 line) |
|---|---|---|---|
| CVE-2026-86248 | tomcat-embed-core | 9.8 | 10.1.60 |
| CVE-2026-86350 | tomcat-embed-core | 9.1 | 10.1.60 |
| CVE-2026-76183 | tomcat-embed-websocket | 9.8 | 10.1.60 |
| CVE-2026-101296 | tomcat-embed-core | 9.1 | 10.1.61 |
| CVE-2026-101356 | tomcat-embed-core | 9.1 | 10.1.61 |
| CVE-2026-116561 | tomcat-embed-core | 9.1 | 10.1.62 |
| CVE-2026-118028 | tomcat-embed-core | 9.1 | 10.1.62 |
| CVE-2026-133325 | tomcat-embed-core (10.1.62 only; clustering with TLS 1.3 + TLS-PSK) | 9.8 | 10.1.63 |

- **Origin.** All come from Spring Boot 3.5.14's managed Tomcat, packed inside HAPI's WAR.
- **Runtime exposure.** Tomcat is the HTTP server of every request. Severity was not discounted
  for that reason.
- **Fix.** A patch-level update within 10.1 (no API change by Tomcat's versioning policy [D]).
  HAPI is not upgraded, so no ADR is needed. The upstream fix would be a newer HAPI build; v9 was
  rejected in A-10.
- **What it is not.** This is not an indiscriminate replacement: exactly three jars of one
  component, one line, with an exact refusal in `patch_war.py`.
- **Compatibility.** Judged by the regression in §6.5.

### 6.4 Spring MVC 6.2.19 (2 Criticals, no fix released)

| | GHSA-pc63-qcmh-9cmg (CVE-2026-47884) | GHSA-j9f9-w8pj-32f8 (CVE-2026-47890) |
|---|---|---|
| Flaw | improper path limitation in `XsltView` | Server-Sent Events stream corruption while rendering fragments |
| Conditions for exploitation | the application renders views with `XsltView`/`XsltViewResolver` [D: advisory] | the application streams fragments over SSE (`SseEmitter`/fragment rendering) [D] |
| Features in this image | no class of HAPI's WAR or of its other 300+ jars references `XsltView`, `XsltViewResolver`, `FragmentsRendering`, `SseEmitter` or `ResponseBodyEmitter` (bytecode search) [M] | same [M] |
| Effective configuration | HAPI serves FHIR REST through its own servlet, not Spring MVC views [I] | same |
| Exposure | internal ingress only; behind the SMART gateway (authenticated) in every planned topology | same |
| Data | synthetic only | same |
| Compensating controls | internal ingress; gateway authentication; no custom controllers added; image rebuilt and re-scanned per candidate | same |
| Residual risk | low (static inspection, not a proof: reflection-based use is not excluded) | low (same caveat) |
| Review | at every Spring Framework release, and before any deployment decision | same |
| Closure | Spring 6.2.20+ (or the fixed line) in a HAPI build, or a patch-level swap like Tomcat's once released | same |

These are **not** exceptions. Any Critical exception needs the owner's individual approval.

### 6.5 Regression (local, upstream checks unchanged)

**[P]** Filled in from `docs/evidence/v0.4.0/hapi/hapi-regression.json` when the run completes.

### 6.6 Deployment policy proposal

| Item | Proposal |
|---|---|
| Candidate | `pdrgcp/hapi-derived:rc2`, built from `Dockerfile.rc2`; image id recorded in the evidence; to be pushed only under G-12 |
| Changes | §6.1 (3 changes) |
| SBOM, scan | `docs/evidence/v0.4.0/hapi/` (summary); rc2: 2 Critical, both Spring MVC, no fix released |
| Fixed | libbrotli1 KEV; 7 Tomcat; OTel agent removed (+15 Highs) |
| Remaining | the 2 Spring MVC Criticals (§6.4), Highs listed in the scan |
| Applicability | §6.4: features not referenced (static) |
| Regression | §6.5 |
| Compensating controls | internal ingress, SMART gateway, no public endpoint, synthetic data |
| Exceptions needed | **two individual Critical exceptions** (the Spring MVC pair), for the owner to grant or refuse; none is assumed |
| Status | HAPI stays **blocked** for authenticated deployment; functional regression is not security approval |

The generator image stays blocked.

## 7. ADR 0014: status and the authenticated S-03 plan (A-11 §4)

The ADR is accepted as direction. Offline work done:

- `CloudRunBackend(verify=True)`: waits for the operation and reads back `manualInstanceCount`;
- profile `PDR_SHIM_PROFILE=s03`; the default is unchanged and an unknown profile is refused.

**Failure classes for checks 10–12** (recorded separately; never merged):

- **Application:** HAPI returns errors.
- **Dependency:** HAPI is unreachable to the gateway. Scale-to-0 produces this class: the front
  end answers with refusal or 503.
- **Infrastructure:** instance crash or restart.
- **Network:** partition or timeout. **Not** reproduced by scale-to-0.

**S-03 authenticated plan (not authorized; not run).**

| Item | Plan |
|---|---|
| Resources | one temporary project; Artifact Registry repository with the gateway image and an approved HAPI image (blocked today: §6.6); Cloud Run services `pdr-s03-gw` and `pdr-s03-hapi` (internal ingress, min 0, max 1); Cloud SQL `db-f1-micro`-class for HAPI's database or HAPI on H2 (to decide; H2 loses data across scale-to-0, which the upstream check already accounts for); service identities: gateway (invoker on HAPI only), HAPI (Cloud SQL client) |
| Cases | the 12 upstream failure checks unchanged through the shim (`run:`/`sql:`, profile s03); timings of scale 0→1; gateway answers while HAPI is at 0; checks 10–12 classified per the classes above |
| Cost [E] | 2 services × ~1 h active (1 vCPU, 2 GiB) ≈ USD 0.15; Cloud SQL micro 2 h ≈ 0.03; Artifact Registry 2 GiB × 2 h ≈ 0.001; contingency 30 % → **≈ 0.25**; envelope proposal USD 0.50 on the spikes line |
| Duration | 2 h window including cleanup (same deadline model as S-02) |
| Security | internal ingress; no public endpoint; ID-token service-to-service auth; no keys; images by digest; HAPI image only after the §6.6 decision |
| Cleanup | services → repository → SQL → identities → project; verified inventory; DELETE_REQUESTED recorded |
| Acceptance | 12 checks run with outcomes recorded per class; no check promoted to "equivalent" without matching upstream's observable behaviour; inventory empty after cleanup |
| Blocked by | the HAPI security decision; G-12 (images); the owner's authorization |

## 8. S-02 pre-flight package (A-11 §3; `tools/s02/`)

### 8.1 Plan as implemented

| Item | Value |
|---|---|
| Project | `pdr-s02-<6 hex>`, labels `pdr-spike=s02`, no parent, new (never reused) |
| APIs | cloudbilling, billingbudgets, sqladmin, iam, iamcredentials |
| Identities | `pdr-s02-admin` (roles/cloudsql.admin), `pdr-s02-client` (roles/cloudsql.client); owner gets Token Creator on both; no keys |
| Instance | `pdr-s02-pg`: POSTGRES_16, ENTERPRISE, db-custom-1-3840, us-central1, ZONAL, 10 GiB SSD, auto-increase **off**, backups **off**, PITR **off**, data cache off, `cloudsql.logical_decoding=on`, deletion protection off |
| Network | public IPv4 with **no authorized networks** and `connectorEnforcement=REQUIRED` (only IAM-authorized connectors such as the Auth Proxy reach it), `sslMode=ENCRYPTED_ONLY`; no VPC, no private IP, no NAT, no Compute Engine |
| Client | Cloud SQL Auth Proxy v2.28.2 (SHA-256 pinned, from the release notes), `--gcloud-auth` with impersonation of the client SA, 127.0.0.1:55433; psycopg 3.3.6 |
| Database users | `postgres` (cloudsqlsuperuser), `legacy` (upstream's owner, REPLICATION), `pdr_norepl` (negative control); passwords generated locally, sent in Admin API request bodies, one pgpass file (600), removed in cleanup |
| wal2json | Cloud SQL lists wal2json among supported decoding plugins [D]; effective availability is case C04 [P] |
| Local helper | a PostgreSQL 16 container `pdrs02-lakehouse-catalog` (127.0.0.1:55434) as DuckLake catalog for upstream's CDC loader; removed in cleanup |
| Budget | BRL 2.50 on the project, alerts 50/90/100 % (notification, not a cap) |
| Watcher | `tools/s02/deadline.sh` (setsid), independent of the session |

### 8.2 Limits and cases

Deadlines from T0:

| Point | Time |
|---|---|
| Provisioning done | +25 min |
| No new case | +75 |
| Planned cleanup start | +80 |
| Watcher automatic cleanup | +90 |
| Planned end | +100 |
| **Window** (incl. cleanup) | **+120** |

From +120 to +150, cleanup is retried only, and it is an incident.

Bounds:

- stalled-slot case: at most 1 GiB of WAL and 10 min;
- disk: 10 GiB without auto-increase, which caps any runaway;
- data: upstream's synthetic generator at its defaults.

| Case | Content |
|---|---|
| C01 | version, wal_level, slots, senders, `max_slot_wal_keep_size`, role attributes |
| C02 | REPLICATION attribute, database owner, upstream schema |
| C03 | denied operations (slot without REPLICATION, read without grant, CREATE ROLE, ALTER SYSTEM) |
| C04 | wal2json v2 with upstream's options: actions B/I/I/U/C/B/D/C, LSN order, peek/get/advance/drop |
| C05 | `pg_switch_wal`, `CHECKPOINT`, `pg_checkpoint` without superuser |
| C06 | settable flags (Admin API flag list) |
| C07 | consumer interrupted and restarted: no loss, no duplicate, lag |
| C08 | upstream unchanged: generate, `cdc_legacy snapshot`, `simulate_changes`, `sync`, `slot-status` (initial load, CDC, ordering) |
| C09 | instance restart: slot and `confirmed_flush_lsn` kept; sync continues |
| C10 | stalled slot under a bounded write loop: retained WAL growth (GiB/h), recovery by sync |
| C11 | Cloud SQL adapter of S-03 checks 6–7: stop/start with post-condition, timings |
| C13 | drop every slot, verify none left |
| C12 | revocation: NOREPLICATION; `cloudsql.client` removed → time until new connections are refused (≤ 300 s observed) |

The level of each finding is kept: local PostgreSQL 16.16 [L] is distinguished from Cloud SQL [M].

### 8.3 Cost [E] (gross list prices, cost/prices.us-central1.json)

| Item | Rate | 2 h | 2.5 h (to the emergency end) |
|---|---|---|---|
| vCPU 1 × 0.0413 + 3.75 GiB × 0.007 | 0.0676/h | 0.135 | 0.169 |
| SSD 10 GiB × 0.000232877 | 0.0023/h | 0.005 | 0.006 |
| Backups | off | 0 | 0 |
| Restart and stop/start (C09, C11) | billed while running; stopped time bills storage only [D] | included | included |
| Network (proxy, a few MB) | — | < 0.01 | < 0.01 |
| Total | | **≈ 0.15** | **≈ 0.18** |
| Failure cases | a second provisioning attempt (+0.07), the window to +150 min | | **≤ 0.25** |

The USD 0.50 envelope covers:

- provisioning;
- storage;
- execution, including restarts and stop/start;
- failures and a full rerun of provisioning;
- deletion: the instance stops billing when deleted [D];
- residuals: nothing is retained with backups off, and the project is deleted.

Combined authorized exposure: 2.17 + 0.50 = **2.67** ≤ 7.00, not counted as spent.

### 8.4 Destructive operations and the residual race (A-11 §3.7)

Before deleting the instance, `cleanup.sh` checks:

- the exact project id pattern, label and parent;
- that the S-02 instance is the **only** instance in the project, by exact name and label;
- then it journals an intent.

Cloud SQL `instances.delete` accepts no etag or generation precondition [D]. Between the check
and the call, another actor could in principle change the instance. That residual window is
**not** closed by the check; it is bounded by the project being temporary and holding nothing
else. There is no lease in a spike project.

### 8.5 Success and interruption criteria

**Success:**

- C01–C11 and C13 run, each case with an outcome;
- the cleanup inventory shows no instance, backup, operation or service account;
- the project is DELETE_REQUESTED and billing is off.

**Interruption** (stop new cases, go to cleanup):

- any resource outside the plan appears;
- the connectivity needs anything beyond the plan;
- a deadline passes;
- an unexpected cost signal;
- any credential appears in output.

## 9. Financial reconciliation procedure (A-11 §2)

There is no read-only API for per-project actual cost, and a billing export is not allowed. The
owner reads the **Cloud Billing Reports** page and supplies figures (never credentials). The
reading must be taken at or after **2026-12-12T22:42Z** (19h42 Brasília). Settings:

- billing account of the spikes;
- time range: 2026-12-11 to the day of the query;
- filter: projects = the G-08 project, then the S-01 project (ids not written in public files);
- group by: service;
- "Promotions and others": shown.

Per project, the owner records:

- gross cost;
- credits (as a positive amount);
- discounts;
- net;
- cost per service;
- the dates covered;
- the note shown about data freshness.

`tools/cost/reconcile.py` validates and records each reading:

- not before the authorized time;
- gross − credits − discounts = net;
- the services add up;
- the BRL→USD rate has a source and a date;
- zero only with explicit evidence;
- an incomplete reading stays `pending`.

Project state is checked read-only (`projects describe`), never restored.

## 10. SD-02 (A-11 §15)

Re-checked 2026-12-11 on PyPI: Checkov 3.4.14 is still the latest and still pins
`asteval==1.0.6`; asteval 1.0.10 has the fix. There is **no official fix**. The temporary,
isolated exception stays as in doc 25. The S-02 tooling runs from a separate environment without
Checkov. SD-02 is re-evaluated before any real WIF.

## 11. Article findings to record (A-11 §17)

- **Security of credentials.** Guard bypasses and their limits (§2). [S]
- **Early renewal.** Effective 3 225 s of a 3 600 s token after cumulative margins (§1). [S]
- **Effective expiry and revocation limits.** S-01 values, unchanged. [M]
- **Multipart and cleanup.** Cost of leaving uploads, from parts × size × time (§3). [E]
- **Image security.**
  - A patch release (Tomcat 10.1.62) added a Critical. [M]
  - A shipped-but-unloaded agent is a finding until removed. [M]
- **Generator separation.** Unchanged.
- **Multiset equivalence.** The method is tested on synthetic multiplicity (§4). [S]
- **Logical replication on managed PostgreSQL.** Cloud SQL vs local differences: S-02 results [P].
- **Times.**
  - Development: effort.md.
  - Provisioning, execution and cleanup: S-02 [P].
- **Reconciled costs** [P].

Nothing here claims one cloud is better than another without equivalent campaigns.
