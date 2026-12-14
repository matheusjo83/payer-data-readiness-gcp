# 44. Proposals after A-24a: preventive pre-execution gate (A-24a-R3) and GCS data-path alternatives

Status: **proposal only** (A-24a-R2, 2026-12-14). Nothing here is implemented, approved or tested on GCP.
No ADR is changed by this document. Labels: [M] measured, [E] estimate, [H] hypothesis, [P] pending.

## 1. A-24a-R3: preventive gate before any execution of an image

Goal: an image (pipeline, generator, HAPI) or a binary inside it is never executed, including during
its own build, until the exact artifact has passed the security gate. Reusable by the three images
through one policy file and one tool; no change to the current gate thresholds (`tools/images/gate.py`).

### Stage 1: acquisition and inspection before the build

- Every external artifact (extension archive, wheel, JAR, agent) is declared in a lock: authorized
  origin (exact host and path template; redirects to another origin refused), SHA-256 of the
  downloaded and of the unpacked file, size, architecture, product version, embedded version (e.g.
  DuckDB footer), signature where the format has one (DuckDB extensions: verified by DuckDB's own
  `LOAD`, so not available before execution; recorded as a limit).
- Acquisition in an isolated stage or host step that only downloads and hashes; nothing is executed.
- Static inventory of compiled components (strings, symbol table, official build manifests such as
  vcpkg ports and overlay ports) written in `pdr.embedded-components/1.0`; a component without a
  version or CPE is **unidentified** and blocks unless the policy names it explicitly.
- Scan of the inventory (CycloneDX SBOM, pinned Grype, identified database) with
  `tools/security/scan_compare.py sbom|embedded`; the gate verdict is computed before any build.

### Stage 2: controlled build

- The Dockerfile only copies verified artifacts into place; no `INSTALL`, `LOAD`, import or execution
  of a gated binary at build time. DuckDB's `INSTALL … FROM <local repo>` would execute DuckDB code
  with the extension: replaced by a plain file copy into `$HOME/.duckdb/extensions/v<ver>/<platform>/`
  [H: DuckDB accepts a copied file without its `.info` metadata — measured with `--network none` in
  A-24a for an already present file; to be re-confirmed only after clearance].
- All network fetches happen in the acquisition stage; the build stages run `--network=none`;
  pip installs `--require-hashes --only-binary=:all:`.
- Provenance recorded: base image digest, lock digests, build arguments, builder version.

### Stage 3: evaluation of the final image

- Immutable identity: local image ID (config digest) and, when pushed later, the registry digest;
  the evaluation records both when available and refuses a tag-only reference.
- SPDX SBOM (pinned Syft), conventional scan and complementary scan of compiled components (same
  Grype and database), SHA-256 of every embedded binary listed in the lock, re-hashed from the image
  filesystem with `docker cp`/`docker export` (no `docker run`).
- Database identity (schema, build time, source checksum) and freshness policy: a maximum age (for
  example 24 h, owner decision [P]) and a rule that a newer database invalidates earlier approvals.
- Policy file (versioned, hashed): thresholds equal to the current gate (zero Critical, no untreated
  KEV, every new High evaluated), plus "no unidentified relevant component".

### Stage 4: execution authorization record

- A record `pdr.execution-approval/1.0` per artifact: image ID, embedded-binary hashes, SBOM hash,
  scan result hashes, database identity, policy hash, verdict, approver (owner) and time, expiry.
- Fail closed in a single checker (`tools/security/exec_gate.py check <image>`, to be written) used by
  every project script and workflow before `docker run`, `docker compose up` or a build step that
  would execute the artifact; it refuses when: no record; image ID differs; a binary hash differs;
  record expired or database older than allowed; policy hash changed; scan missing or incomplete
  (both scans required); identity cannot be confirmed (tag only, image missing); verdict not "pass".
- Tamper protection: the record is committed to the repository through a reviewed pull request (the
  ruleset makes it immutable after merge), and the checker recomputes every hash instead of trusting
  stored values; an optional detached signature is out of scope without a key-management decision
  (no new keys are authorized).
- Scope, stated plainly: the checker controls the project's scripts, tests and workflows. **It does not
  prevent a person or another process on the host from running `docker run` by hand**; local default
  tags pointing to a blocked image remain a risk handled by keeping them on cleared images.

### Stage 5: adversarial tests (all offline, synthetic images or fixtures)

Image replaced after approval; image ID different from the record; altered SBOM; missing scan;
incomplete scan (conventional only); stale database; unknown compiled component; approval of another
image; edited approval record (hash mismatch); premature execution during build (a Dockerfile with
`LOAD`/`RUN <binary>` of a gated file must be refused by a static Dockerfile check); premature
execution in CI (a workflow step that runs an image without calling the checker, detected by
`check_workflows.py`); fallback to a default tag (tag resolves to an unapproved image ID).

Effort [E]: 1–2 working sessions for the checker, the Dockerfile check and the tests; no cloud.

## 2. GCS data path without the blocked httpfs: preliminary alternatives

Context: ADR 0004 / doc 03 §5 list S1 (httpfs `gs://` with **HMAC keys**: not authorized, and still
httpfs), S2 (httpfs with a short-lived bearer token: measured in S-01, needs httpfs) and S3 (Cloud Run
Cloud Storage volume, gcsfuse). Correction to A-24a-R1: "S1" was cited there as a path without httpfs;
it is not. The httpfs-free path is S3.

| Criterion | A. S1 (HMAC) | B. GCS volume (S3, gcsfuse) | C. Profiles with/without httpfs | D. Later official DuckDB |
|---|---|---|---|---|
| Needs httpfs | yes | no | only the profile that writes GCS | yes, from a cleared build |
| Credentials | permanent HMAC key: **not authorized** (Q-06) | workload identity, refreshed by the mount | as A/B per profile | bearer token (S2), refresh per statement [H] |
| Read/write semantics | object store via S3 API | not POSIX: no atomic rename, no appends, limited locking; DuckLake writes immutable Parquet files [H] | per profile | as S2 |
| Atomicity / concurrency | per object | per object; no file locks across instances; DuckLake commits go through the Postgres catalog [H] | per profile | per object |
| DuckLake compatibility | as upstream | to measure (doc 21 spike, not run) | per profile | major version: catalog format [P] |
| Consistency / recovery | strong per object (GCS) | strong per object; cache settings of the mount matter [P] | — | — |
| Cost [E] | none extra | none extra for the mount; same storage operations | none | none |
| Performance | network | mount overhead, cache tuning [P] | — | — |
| Portability | S3-compatible | Cloud Run specific | — | — |
| No NAT | yes (Private Google Access) | yes | yes | yes |
| Status | rejected unless the owner accepts a permanent key | candidate; doc 21 spike pending authorization | useful only with B or D for the GCS profile; postgres_scanner remains needed (OpenSSL findings) | wait for an official build that passes the gate |

Preliminary recommendation [H]: plan B (S3, gcsfuse) as the GCS path to evaluate, keep C as packaging
discipline (no httpfs where it is not needed), and track D. None of these removes the OpenSSL findings
in `postgres_scanner`, which upstream needs for CDC; the gate for that extension stays the blocker.
Nothing here starts a cloud test.
