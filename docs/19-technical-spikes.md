# 19. Mandatory technical spikes (brief §4)

Status: 2026-12-11. Required before authorizing the full GCP implementation. Each spike has an
offline part (local, emulators, no cost) and a GCP part (its own authorization under G-14, paid
from the "spikes and equivalence" line, USD 7.00). No spike changes the approved architecture
without evidence and a decision brought back to the owner. Status values: NOT STARTED,
OFFLINE IN PROGRESS, OFFLINE DONE, GCP PENDING AUTHORIZATION, DONE.

## S-01 — DuckLake and Google Cloud Storage

| Question | Method (offline → GCP) | Pass criterion |
|---|---|---|
| Authentication without permanent keys | DuckDB 1.5.6 `httpfs` with a bearer token from the metadata server (S2) vs gcsfuse volume (S3) | a full upstream DuckLake write/read with no HMAC key and no key file |
| Temporary credentials | token expiry during a long step (token lifetime 1 h [D]) | the step survives a token refresh or fails cleanly and resumes |
| Data persistence | write in job A, read in job B | `EXCEPT ALL` empty both ways |
| Catalog and metadata persistence | catalog on Cloud SQL; snapshot list after restart | same snapshots and files |
| Transactional integrity | upstream commit retries; kill during commit | no orphan visible in the catalog; orphans listed |
| Read/write concurrency | concurrent writers as upstream (dbt + ingest) | upstream behaviour; the known commit conflict recorded, not hidden |
| Memory | peak RSS per step, in-memory filesystem accounting | below the task limit with margin; numbers measured |
| Ephemeral filesystem | spill and temp directories | no step depends on local persistence |
| Recovery after interruption | SIGTERM mid-step | rerun converges to the same result |
| Storage and operation costs | object and operation counts per step | priced with the snapshot; class A/B counts measured |
| Baseline compatibility | same pins (`upstream.lock`) | no upstream code change beyond a listed adapter |

Offline status: gcsfuse path **analysed** (doc 21, semantics matrix and G-14 test plan; no
experiment); bearer-token path **probed offline** (A-07 §8.1, `tools/spikes/s01_bearer_probe.py`,
evidence `docs/evidence/v0.3.0/s01-bearer-probe.json`; level: simulation of request shapes against
a local recording stand-in of the XML API, chosen over a third-party emulator image so the
recorder sees every header; **not** real Cloud Storage). GCP status: object-store side DONE (A-09, doc 28); catalog side with S-02/S-03.
Fallback order if S2 fails: S3 (gcsfuse); an HMAC key is **not authorized** (Q-06).

| Question | Offline result (DuckDB 1.5.6 + DuckLake, upstream pins) | Still open |
|---|---|---|
| Bearer token without HMAC | `CREATE SECRET (TYPE gcs, BEARER_TOKEN …)` accepted; **every** request carried `Authorization: Bearer` (10/10) | real GCS acceptance of these XML-API requests with an OAuth token [D says OAuth is supported; shapes not yet tried] |
| Request shapes | single `PUT` per file (no multipart at these sizes), `HEAD`, ranged `GET` (206), list with `list-type=2&prefix` | multipart for large files [P]; GCS support of `list-type=2` [H] |
| DuckLake write/read | attach with `DATA_PATH gs://…`, create, insert, read and snapshots succeeded; 2 data files written | catalog on Cloud SQL (here a local file catalog) |
| **Temporary credentials** | the secret holds a static token; nothing in DuckDB refreshes it. OAuth access tokens last 1 h [D] | **finding**: a step longer than the token lifetime fails mid-write unless the token is refreshed; upstream code must stay unchanged, so the options are a wrapper that re-creates the secret between statements [H], step splitting, or gcsfuse (S3). Measured step durations: doc 06 local benchmark |
| Integrity, concurrency, persistence, recovery, memory | not shown by a stand-in | G-14 test plan (doc 21 §4) |

No compatibility with real Cloud Storage is claimed from this probe.

### S-01 authenticated (A-09 §5): executed 2026-12-11

Ran against real Cloud Storage in a temporary project, deleted afterwards. Full results are in doc 28 §9; the cost is pending.

- **Passed:** 21 of the 22 cases; case 19 is recorded by design.
- **Key measurements:** Cloud Storage accepted an expired token for about 20–80 s after expiry.
  Expired and invalid tokens get the same 401. Impersonated tokens cannot be revoked.
- **DuckLake and multipart:** the orphan-deletion function fails on GCS (HTTP 400). Failed
  statements leave incomplete multipart uploads.
- **Logging:** DuckDB HTTP logging writes the bearer token in clear.

The rows "Authentication without permanent keys", "Temporary credentials" and "Transactional
integrity" are answered for the object-store side. The catalog on Cloud SQL stays S-02/S-03 scope.

### S-01 token expiry: fifth-brief evaluation (A-08 §5), offline

Treated as a priority risk. New probe `tools/spikes/s01_token_rotation.py` (evidence
`docs/evidence/v0.3.0/s01-token-rotation.json`) runs DuckDB 1.5.6 + DuckLake (upstream pins) against
the local XML-API stand-in; a token "expires" when the stand-in stops accepting it (401). Level:
**simulation**. Nothing ran against GCP; authenticated S-01 is not covered by the G-08 authorization
and was not run.

Probe results (measured locally):

| Scenario | Observed |
|---|---|
| A. expired before a DuckLake insert | `HTTPException ... 401` on the data-file `PUT`; snapshots unchanged (2 → 2); catalog readable; after `CREATE OR REPLACE SECRET` with a new token the **same connection** inserted; counts exact (21 000 distinct) |
| B. expired in the middle of a multipart write (3 M rows; parts accepted, completion `POST ?uploadId` refused) | statement failed ("multipart upload finalization: 401"); **no snapshot committed** (4 → 4), table empty; retry after replacing the secret succeeded; 3 000 000 rows, all distinct, one snapshot added; the uploaded parts of the failed upload stayed in the store (orphan parts) |
| C. expired before a read | the read **succeeded from DuckDB's cache** without reaching the server: an expired token is not always noticed; failure on an uncached read is the A case on `GET` [H] |
| Exposure | token values appeared in no error message and no client output (checked for each of 4 tokens) |

Evaluation of the 15 points:

| # | Point | Evaluation | Level |
|---|---|---|---|
| 1 | Temporary credential renewal | DuckDB never refreshes a `BEARER_TOKEN` secret. Renewal = `CREATE OR REPLACE SECRET` in the same connection; works between statements (A, B) | simulation |
| 2 | Token from the workload identity | Cloud Run jobs get an access token from the metadata server (`/computeMetadata/v1/instance/service-accounts/default/token`, `expires_in` ≤ 3 600 s, refreshed by Google ahead of expiry [D]); no key, no HMAC. Not exercised | documentation |
| 3 | Renewal between steps | each `pdr-step` invocation is a new process/task: reading a fresh token at step start is natural; a step's whole duration must stay within the token's **remaining** life, not 1 h | design |
| 4 | Controlled DuckDB reconnection | not needed for renewal: replacing the secret suffices on the open connection (A, B). Reconnection only after a crash; the catalog survives (B) | simulation |
| 5 | Updating secrets in memory | `CREATE OR REPLACE SECRET` is in-memory (no persistent secret); the token never written to disk by DuckDB [D for `CREATE SECRET` without `PERSISTENT`] | simulation + documentation |
| 6 | Operations longer than 1 h | **one statement cannot be renewed mid-flight**: if a single statement outlives the token it fails (B). Upstream steps measured locally: longest 371 s (doc 06); real GCS durations unknown [P]. Splitting a step below 1 h does not cover a statement that starts with a nearly expired token: the wrapper must refresh when the remaining life is below a margin (e.g. 15 min) before each statement | simulation + design |
| 7 | Expiry during read | fails with 401 on uncached data [H], or is masked by the cache (C) | simulation |
| 8 | Expiry during write | fails the statement; nothing committed (A) | simulation |
| 9 | Expiry during commit | the multipart completion is the data commit point: refused → no DuckLake snapshot (B). The catalog commit itself is a database transaction (Cloud SQL in the target), not authenticated with this token; a failure after the data files are complete but before the catalog commit leaves orphan files, not a corrupt table [H, DuckLake design] | simulation + hypothesis |
| 10 | Transactional recovery | the failed statement rolled back in the catalog; retry produced exact data (B) | simulation |
| 11 | Idempotency | a retried **statement** is idempotent only if the statement is (an `INSERT` retried after a failure seen by the client but committed by the server would duplicate) — upstream steps are re-runnable by design (`pdr-step` claims make a duplicate execution exit 4; doc 10 §2.2) | design |
| 12 | Concurrency | tokens are per process; concurrent steps each hold their own. DuckLake commit conflicts are upstream's behaviour (recorded, not hidden). Not exercised under expiry | hypothesis |
| 13 | DuckLake catalog integrity | intact in A and B (snapshots, counts, distinct ids); orphan parts/files possible — need `ducklake_cleanup_old_files` / a lifecycle rule aborting incomplete multipart uploads (GCS XML multipart uploads are billed until aborted [D]) | simulation |
| 14 | Safe retries | retry the **statement** after replacing the secret, only on 401/403 classes; never blind retries of non-idempotent upstream steps (rerun the step through `pdr-step`) | design |
| 15 | No token in logs | not in error text or output (measured); the wrapper must never log the secret SQL; Cloud Logging captures stdout/stderr, so DuckDB query logging must stay off for the `CREATE SECRET` statement | simulation + design |

**Cloud Run jobs lifecycle:** a task runs up to 24 h (timeout configurable [D]) and can read the
metadata server at any time, so a fresh token per step is available. Two designs, neither
implemented (upstream code unchanged):
(a) **step-level**: `pdr-step` fetches a token, exports it, and the step creates its secret at start;
fails for a single statement longer than the remaining token life;
(b) **statement-level wrapper**: a DuckDB connection wrapper (in the adapter layer, not upstream)
that refreshes the secret before each statement when the remaining life is below a margin; still
fails for one statement longer than ~45 min.
Alternative paths: gcsfuse (S3, Google's own token refresh; doc 21) — recommended fallback for
long statements. HMAC keys not introduced (Q-06).

**Real validation plan (separate, needs its own authorization; not under G-08):** in a temporary
project as G-08, one bucket, one SA without keys, impersonated tokens with short
`--lifetime` (e.g. 300 s, needs `iam.allowServiceAccountCredentialLifetimeExtension` only for
longer, not for shorter [D]):
(1) the bearer probe's 10 request shapes against real GCS (XML API, `list-type=2`, multipart);
(2) A/B/C above with a real expiring token (token lifetime 5 min, statements over 5 min);
(3) orphan multipart parts listed and aborted; lifecycle rule `AbortIncompleteMultipartUpload`;
(4) audit logs: no token, statuses; (5) cost: a few hundred class A/B operations and < 1 GB-hour,
estimate below USD 0.30 [E, to price at the time]. Cloud Run and Cloud SQL not needed for (1)–(4);
the metadata-server path (point 2) needs Cloud Run (blocked, §17).

## S-02 — Cloud SQL and CDC

| Question | Method | Pass criterion |
|---|---|---|
| PostgreSQL 16 | `SHOW server_version` | 16.x recorded |
| wal2json compatibility | `format-version 2` with upstream's options | same change records as upstream on the same batch |
| Replication slots without superuser | REPLICATION user in `cloudsqlsuperuser` [D] creates, peeks, advances, drops a slot | all four operations succeed or the gap is recorded |
| Missing superuser | `pg_switch_wal()`, `CHECKPOINT` [P] | adapter from AWS's non-superuser drill, logic unchanged |
| Initial load | upstream `seed` then slot creation order | identical to upstream |
| Incremental capture | upstream `cdc-check` | identical counts and EXCEPT ALL |
| Recovery after interruption | kill the consumer; restart | no lost or duplicated change beyond upstream's contract |
| WAL retention | `max_slot_wal_keep_size` flag [P] | flag set or the difference documented |
| Abandoned-slot cost | disk growth with a stalled slot over a bounded time | measured GiB/h; priced; cleanup drops slots |
| GCP-specific adapters | list every difference | each one in the reuse ledger or the adapter list |

The CDC semantics of upstream are preserved: the spike measures, it does not redesign.
Offline status (0.3-04, 2026-12-11, `tools/spikes/s02_slot_drill.sh`, evidence
`docs/evidence/v0.3.0/s02-slot-drill.json`, level L — local container, not Cloud SQL): upstream's own
legacy image (PostgreSQL 16.16, wal2json 2.7-2.pgdg13+1) with upstream's server settings; a role
`LOGIN REPLICATION NOSUPERUSER` **creates, peeks (upstream's wal2json options: 10 records
B,I,I,C,B,U,C,B,D,C), advances and drops** a slot; negative control without REPLICATION is refused.
Findings: (1) the image refuses wal2json unless `output_plugin_libraries` allowlists it (upstream
sets it; Cloud SQL's equivalent is unknown [H]); (2) upstream's WAL-retention drill
(`scripts/slot_drill.py`) needs `pg_switch_wal` and `CHECKPOINT`: denied to the role, but delegable
in PostgreSQL 16 (`GRANT EXECUTE ON FUNCTION pg_switch_wal()`, predefined role `pg_checkpoint`),
both verified locally; whether Cloud SQL lets `cloudsqlsuperuser` grant them is [H]. Not yet done
offline: initial load, incremental capture with upstream `cdc-check`, interruption recovery,
abandoned-slot growth (need the full upstream stack: 0.3-03). GCP status: GCP PENDING
AUTHORIZATION.

Extension (A-07 §8.2, same script and evidence file, level L — local PostgreSQL 16.16 only; a second
container of the same image, because `-c` settings override `ALTER SYSTEM`):

| Case | Result (local) | What it does **not** show |
|---|---|---|
| Plugin outside `output_plugin_libraries` (`test_decoding` with `pgoutput,wal2json`) | refused: "may not be used as an output plugin" | the Cloud SQL equivalent of the allowlist [H] |
| WAL cap 48 MB, slot left behind ~8 switched segments of writes | `wal_status` reserved → **lost**; reading refused: "can no longer get changes" | Cloud SQL's flag and its storage auto-increase interaction [H] |
| Recovery as the non-superuser | lost slot dropped, new slot created, new changes read (3 records) | upstream's re-snapshot after loss (`slot-drill` recovery path) — needs the full stack |
| Server restart | slot and `confirmed_flush_lsn` kept | Cloud SQL maintenance or failover behaviour [H] |
| Delegation revoked | `pg_switch_wal` and `CHECKPOINT` denied again | whether `cloudsqlsuperuser` can grant `pg_checkpoint` [H] |

The delegation shown here is local PostgreSQL behaviour; **it is not assumed to work on Cloud SQL**.

### S-02 fifth-brief separation (A-08 §6): local facts, Cloud SQL expectations, hypotheses

No Cloud SQL was created (A-08 keeps it blocked). Each line keeps the classes apart:
**L** confirmed on local PostgreSQL 16.16 (drill evidence), **D** Cloud SQL documentation,
**H** hypothesis, **P** authenticated validation pending.

| Topic | L: local PostgreSQL | Cloud SQL expectation | Class | Permission limit | Pending (authenticated) |
|---|---|---|---|---|---|
| wal2json | plugin 2.7 loads; upstream's options give the expected records | wal2json, pgoutput and test_decoding supported; `cloudsql.logical_decoding=on` needs a restart [D: configure-logical-replication, discovery sources] | L + D | none known | version and option compatibility on the instance |
| `output_plugin_libraries` | without the allowlist the plugin is refused; with it, allowed | no such user-settable parameter documented on the pages read | L + H | flags are managed by Cloud SQL | whether an allowlist exists or is needed |
| WAL retention cap | slot lost past `max_slot_wal_keep_size`; reads refused | flag settable on Cloud SQL [P] | L + H | flag list managed | flag availability and storage auto-increase interaction |
| Slot loss and recovery without superuser | lost slot dropped and recreated by the REPLICATION role; new changes read | `cloudsqlsuperuser` members with REPLICATION manage slots [D] | L + D | no SUPERUSER on Cloud SQL [D] | upstream's re-snapshot path on the instance |
| `pg_switch_wal()` | denied to the role; `GRANT EXECUTE` delegation works locally | unknown whether `cloudsqlsuperuser` holds the right to grant it | L + H | function owned by a superuser | grant possible or the drill needs another WAL push |
| `CHECKPOINT` | denied; `pg_checkpoint` membership works locally | unknown whether `cloudsqlsuperuser` can grant `pg_checkpoint` | L + H | predefined role administration | as left |
| Delegation revoke | revoked rights denied again | same SQL semantics [H] | L + H | — | verify on the instance |
| Restart | slot and `confirmed_flush_lsn` kept | maintenance/failover may differ [H] | L + H | maintenance windows managed by Google | observe a restart and a maintenance event |

Nothing in the L column is claimed for Cloud SQL; the adapter list (Cloud SQL adaptations of
upstream `cdc-check`) stays open until an authenticated S-02 (G-14).

## S-03 — Cloud Run

| Question | Method | Pass criterion |
|---|---|---|
| Sidecar communication | gateways → HAPI on localhost | upstream API checks pass |
| Start-up order and dependencies | `container_dependencies` + startup probes (Terraform module) | HAPI healthy before gateways receive traffic |
| Health checks | startup and liveness probes per container | failures visible and attributed |
| Cold start | time from revision ready request to first 200 | measured n ≥ 3 |
| CPU/memory limits | per-container limits vs HAPI needs | no OOM at 1x; numbers measured |
| Concurrency | upstream k6 scenarios later; C1 only smoke | recorded |
| Persistence | nothing persisted in the instance | confirmed |
| Timeouts | request timeout vs `$export` duration | upstream export completes |
| Scalability | min = max = 1 for equivalence; scaling only in performance campaigns | recorded |
| Failure behaviour | `fhir-failure-check` through an adapter | each of the 12 checks classified |
| Costs | instance-based billing per vCPU-s and GiB-s | measured vs estimate |
| One service vs separate services | same checks with HAPI and gateways split into services | decision with measured evidence brought to the owner |

Offline status: **OFFLINE IN PROGRESS** — the Terraform module `run-service` expresses the
one-service option (gateway, two HAPI containers and the auth container as sidecars, 4 vCPU and
8 GiB in total for C1), start-up dependencies and probes; the campaign tests assert internal-only
ingress, a single instance (min = max = 1) and private egress, and a mutation test detects
scale-out and public ingress (level S, v0.2.0). The separate-services option is not written yet
(v0.3.0, item 0.3-05). Nothing about runtime behaviour is known until the GCP part.

Failure-check adapter classification (A-07 §8.3, 0.3-05; inspection of upstream
`fhir/failure_check.py` at the pinned commit; level: inspection, nothing run on GCP):

| # | Upstream check (group) | Platform call | Through the shim (0.3-03) | Class |
|---|---|---|---|---|
| 1 | 5-second token expires, refused, new one accepted | none | — | portable as is |
| 2 | six exports at once: two accepted, four 429 | none | — | portable as is |
| 3 | the accepted ones complete | none | — | portable as is |
| 4 | same export twice: two jobs, same resources | none | — | portable as is |
| 5 | job cancelled twice: 202 then 404 | none | — | portable as is |
| 6 | legacy DB down: 503 with Retry-After | `docker stop payer-legacy-db` | refused today; a Cloud SQL backend (activation policy NEVER) is possible [H] | adapter needed; minutes-long stop and restart, billed while it runs |
| 7 | the database started again | `docker start payer-legacy-db` | as 6 (activation policy ALWAYS) [H] | adapter needed |
| 8 | once back: the export completes in the same run | none (after 6–7) | — | depends on 6–7 |
| 9 | once back: a new export completes | none | — | depends on 6–7 |
| 10 | FHIR server unreachable: 503 | `docker inspect` + `docker network disconnect` | **refused**: sidecars share localhost in one Cloud Run instance; no network partition between them exists | not reproducible in the one-service option; separate-services option could use ingress or scaling [H] |
| 11 | FHIR server reachable again | `docker network connect` | refused | as 10 |
| 12 | once back: an export completes | none (after 10–11) | — | depends on 10–11 |

Result: 5 checks portable unchanged, 4 depend on a Cloud SQL stop/start adapter, 3 not
reproducible in the one-service option. The refused calls make the step `refused` (exit 2), never
a silent pass; the equivalence matrix will show those checks as not shown on GCP. Decision on
the adapter for 6–7 and on the service split belongs to G-14 evidence.

### S-03 fifth-brief revision (A-08 §7): adapters and alternatives

**Checks 6–9 (Cloud SQL stop/start adapter): implemented offline.** The shim routes a map value
`sql:<instance>` to a Cloud SQL Admin API backend (`runtime/pdr_step/shim.py`
`CloudSqlBackend`): `docker stop/kill` → `settings.activationPolicy = NEVER`, `docker start` →
`ALWAYS`, `restart` → `instances.restart`; each call waits for its operation to be `DONE` and
fails (exit 1) on an error, a non-2xx answer, a missing operation or a timeout — never a false
"stopped". Tests: request shapes, polling, failure paths, routing per name, refusal of
`network disconnect` (`tests/test_pdr_step.py`, simulation). Equivalence class: **adapted, not
equivalent**: a container stop takes seconds, an instance stop minutes [H: to measure]; the
upstream check's expected `503 Retry-After` while the database is down may see connection errors
of a different shape during the transition; the instance bills while running. Classified
`adapted` in the matrix only after an authenticated run shows the same outcomes.

**Checks 10–12 (FHIR server unreachable, back, export completes): not reproducible in one
Cloud Run service** (sidecars share localhost; there is no network between them to cut).
Alternatives, compared (none applied: an architecture change needs an ADR and the owner):

| Alternative | Failure fidelity | Functional equivalence | Cost (C1 scale) | Complexity | Security | Impact on the production architecture | AWS/Azure comparability |
|---|---|---|---|---|---|---|---|
| A. HAPI as a separate Cloud Run service; outage by manual scaling to 0 (shim `run:`) | high for "server down"; not a partition (the gateway sees a refused/503 from the front end, not a timeout) | same 3 checks run unchanged except the docker verbs | + one service's instance time (≈ minutes) [E] | medium: a second service, internal ingress, auth between services | internal-only ingress kept; one more service identity | yes: changes the one-service decision (ADR 0001/S-03) | AWS runs HAPI as its own task: closer |
| B. Experimental profile only for the failure campaign (split services there, one service in C1) | as A, in that campaign only | two topologies to keep comparable | as A, only in G-14 | high: two topologies | same as A | none on C1; documented divergence | partial |
| C. Fault-injection proxy sidecar between gateway and HAPI (toggle by a control endpoint) | medium: simulates refusal/timeout at the proxy, not a server crash | upstream check unchanged except the docker verbs mapped to the proxy toggle | negligible | medium: a new component in the request path | a control endpoint must be internal and authenticated | a test-only component in the data path (must be absent in performance runs) | low: other clouds cut the network |
| D. Simulated dependency outage (HAPI container told to stop via its own admin/health hook) | low–medium: depends on HAPI having such a hook [H: none known] | unclear | negligible | high | — | none | low |
| E. Recovery-equivalent strategy (restart the whole service revision) | low: tests restart recovery, not partial unreachability | different check; must not be called equivalent | small | low | unchanged | none | low |

Recommendation for the owner's decision at G-14: **A or B** (fidelity closest to upstream's
"server out of reach", lowest risk to the request path), with C only if the split proves
infeasible. Until then, checks 10–12 stay **not shown on GCP** (refused, exit 2), never passed or
removed.

## Recording

Each spike writes `docs/evidence/<version>/spike-S-0x/` with its plan, commands, sanitized raw
output, measurements labelled measured/estimate, and its decision record. A failed spike is kept.
