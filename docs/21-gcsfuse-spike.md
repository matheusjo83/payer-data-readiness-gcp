# 21. Spike S-01 (gcsfuse path): DuckDB/DuckLake over Cloud Storage FUSE — offline analysis

Status: offline analysis, 2026-12-11 (Q-06, backlog 0.3-09). **No experiment has run; nothing
here claims equivalence with a POSIX filesystem or with the upstream local storage.** Every row is
[D] (documented behaviour), [H] (hypothesis) or PENDING (needs G-14 or a local run).

Source for [D]: Cloud Storage FUSE `docs/semantics.md` (GoogleCloudPlatform/gcsfuse, default
branch, fetched 2026-12-11, SHA-256 prefix `afdddd486e295ea4`; not pinned to a release — re-read against the
gcsfuse version actually used by Cloud Run at G-14).

## 1. Why gcsfuse at all

S-01 prefers DuckDB `httpfs` with a short-lived bearer token (no key). gcsfuse is the fallback
(S3): the mount authenticates with the workload's own identity (Cloud Run volume mount, metadata
server), so no HMAC key or key file exists. Permanent HMAC keys remain forbidden (Q-06).

## 2. Semantics matrix

| Property | gcsfuse behaviour | What DuckLake needs [H] | Risk | Test (offline → G-14) |
|---|---|---|---|---|
| Authentication | ADC / service identity of the mount [D: Cloud Run volume mounts] | read/write on the data prefix only | wide bucket grant | IAM model: prefix condition; G-14: denied write outside prefix |
| Writes | v3+: streaming writes, new sequential files only; anything else falls back to staged writes in `--temp-dir` [D] | Parquet files written once, sequentially, never modified [H] | fallback to staging consumes memory (Cloud Run tmp is in-memory) | count fallback trace logs; peak RSS |
| Durability point | streaming: object finalized **only at close**; fsync does not finalize [D] | the catalog commit must happen after the data file is closed [H: DuckLake order] | commit referencing an unfinalized file | kill between close and commit; catalog must not list a missing file |
| Atomic rename | file rename is not atomic on flat buckets [H: copy + delete]; directory rename only on HNS buckets (atomic) or non-atomically with `--rename-dir-limit` [D] | none if DuckLake writes final names directly [H] | a write-temp-then-rename pattern would be non-atomic | strace/log of renames during a full run (offline on a local mount is not representative: PENDING G-14) |
| Concurrent writers, same object | across mounts the first flush wins, others get ESTALE [D] | DuckLake uses unique (UUID) file names, conflicts resolved in the catalog DB [H] | none if names are unique; ESTALE otherwise | two writers, same table, catalog conflict recorded as upstream |
| Consistency | close-to-open **only with caches disabled**; stat/type caches on by default (TTL 60 s), negative cache 5 s [D] | a reader opens files listed by the catalog, after the writer closed them | stale stat/negative entry hides a new file for up to the TTL | mount with `metadata-cache:ttl-secs: 0` and negative TTL 0 for multi-writer runs; measure the cost |
| Catalog persistence | not on gcsfuse: catalog on Cloud SQL (S-02) | transactional catalog | a DuckDB-file catalog on gcsfuse would rely on random writes and locks gcsfuse does not provide [D: no locking listed; random writes re-upload the object] | rejected by design |
| Cache | optional file cache, kernel list cache [D] | not needed for correctness | memory and stale reads | off by default in this project |
| Memory | ~96 MiB per file open for streaming writes; global block limit, then fallback to staging [D] | number of concurrently open Parquet writers per step [H] | OOM in a 2–4 GiB task | measure peak RSS per step (PENDING G-14) |
| Recovery after failure | unclosed files leave no object (streaming) or a temp file until unmount (staged) [D] | upstream retry of the step | orphan data files without catalog rows; DuckLake cleanup lists them [H] | SIGTERM mid-write; rerun converges; orphans counted |
| Directory removal | unlink of a directory is not atomic (list then delete) [D] | DuckLake removes files, not directories [H] | race with a concurrent writer | none needed unless observed |
| Operation costs | every stat/list/open is a GCS operation; caches reduce them [D] | — | disabling caches raises class B (and list: class A) operations | count operations per step and price them with the snapshot (doc 06) |

## 3. Conclusions (offline)

1. gcsfuse is plausible **only** for DuckLake's write-once Parquet data path, with the catalog on
   Cloud SQL; it is not a general POSIX substitute [H].
2. For multi-writer steps the safe configuration disables stat/type/negative caches, which trades
   consistency for more GCS operations; the operation cost must be measured, not assumed.
3. Memory for streaming writes (≈96 MiB per open file) and staged fallbacks count against the
   Cloud Run memory limit.
4. Nothing above is validated: S-01 stays NOT STARTED offline and PENDING AUTHORIZATION on GCP.

## 4. Test plan for G-14 (unchanged gates)

Upstream DuckLake pipeline unchanged; data path on a gcsfuse volume mount with caches off; catalog
on Cloud SQL. Measure: success of the full run, ESTALE count, fallback count, peak RSS, GCS
operations by class, run time; repeat with the `httpfs` bearer-token path (S2) and compare. Any
difference from the upstream local results is reported, not hidden.
