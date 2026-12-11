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
experiment); bearer-token path **NOT STARTED** (backlog 0.3-02, fake-gcs-server [H: precondition
and auth fidelity to check]). GCP status: GCP PENDING AUTHORIZATION. Fallback order if S2 fails: S3
(gcsfuse); an HMAC key is **not authorized** (Q-06).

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

## Recording

Each spike writes `docs/evidence/<version>/spike-S-0x/` with its plan, commands, sanitized raw
output, measurements labelled measured/estimate, and its decision record. A failed spike is kept.
