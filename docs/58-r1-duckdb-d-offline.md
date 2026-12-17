# 58. R1 DuckDB D (offline): driver adjustments, recipe, pending identities, equivalence

Status: **offline, partial**, as authorized on 2026-12-17 (R1 offline with driver adjustments (a) and (b)).
Nothing was downloaded, built, scanned or run. No environment, anchor or active policy changed. ADR 0018
(alternative D) and ADR 0019 (B2, accepted conditionally) apply.

## 1. Driver adjustments (gate 1.8.0)

| Adjustment | What changed | What did not change |
|---|---|---|
| (a) early approval check | `run_approved` reads the run's approval history and runs `env_approval.check` for the expected image, run and attempt **before** the rebuild; a wrong, reused or rejected approval refuses in seconds (`approval_not_bound`, `approval_rejected`) and nothing is built | the final check: after the rebuild, the history is read **again** and SG4 (through SG5) binds the approval to the rebuilt record, the artifact actually executed; a rejection added during the rebuild still refuses |
| (b) one build per job in B2 | `build` and `run_approved` call the pipeline with `builds=1` | two independent builds are still compared cryptographically: the `build` job's and the `execute` job's (other runners), by image ID and artifact digest (config digest, hence every layer, manifest, platform, components, build); `prepare` (signature modality) keeps two builds on one runner |

Tests: early refusal with no rebuild and no `docker` call for missing, other-attempt, other-run and rejected
approvals; a good early check followed by a rejection still refuses; a good early check with a record SG4 refuses
still never runs; B2 asks for one build per job and the signature path for two; mutations of the early check and
of the second read are caught.

## 2. Recipe (structure; identities pending)

Inputs, all through SG0 acquisitions (download-only, hashed, never executed before SG2):
`candidates/duckdb-d/sources.json` lists the sources pinned by commit or version: duckdb-python `802a345b…`,
DuckDB `069cc9f9…`, httpfs `4bc690db…`, postgres_scanner `318dabb2…`, ducklake `ac7595b0…`, vcpkg release
`2026.10.16`, curl 8.24.0 and PostgreSQL 18.7 (libpq) overlay sources.

Build (one Dockerfile, `--network=none`, base by digest):
1. Unpack the sources from the build context; vcpkg ports read their source files from an asset cache keyed by
   SHA-512 (`X_VCPKG_ASSET_SOURCES=clear;x-azurl,file:///downloads,,read`), so no download happens.
2. Overlay ports for curl 8.24.0 and libpq 18.7; vcpkg baseline from the release; OpenSSL 3.6.5, zlib 1.3.2,
   CRoaring from that baseline.
3. Build the duckdb-python wheel with the three extensions statically linked (DuckDB's extension configuration),
   `SOURCE_DATE_EPOCH`, path-prefix maps; install it into a slim runtime stage with `--no-index --require-hashes`.
4. Runtime image: non-root user, empty read-only extension directory, command `selfcheck.py`.

**Identities still missing** (each blocks a complete specification; none is guessed):

| Identity | How it is obtained | Needs |
|---|---|---|
| SHA-256/SHA-512 of the 8 listed sources | `tools/security/gate/lock_record.py`, recorded twice independently (`--expect`) | authorization to download (no execution, USD 0) |
| vcpkg port sources of the baseline used by the three extensions (OpenSSL, zlib, CRoaring, brotli, zstd, lz4 and transitive) | read the port files at the release commit, then record | same |
| vcpkg tool binary and the Python build requirements (scikit-build-core, pybind11, setuptools-scm, CMake, Ninja) | pinned versions, recorded hashes | same |
| Builder and runtime base images | digest of an official image with the toolchain (manylinux 2.28 or a Debian slim plus a pinned toolchain) [H] | read-only registry lookup |
| GitHub source archives' byte stability | two recordings must match; if they differ, use release tarballs or a git checkout by commit | recording |

## 3. Policy proposal (not active; an owner PR)

- SG0 artifact type `source-archive`: origins `https://github.com/duckdb/`, `https://github.com/microsoft/vcpkg/`,
  `https://curl.se/download/`, `https://ftp.postgresql.org/pub/source/` and the port origins once known; minimum
  authenticity `pinned_in_trusted_lock`; signature `recommended` (curl and PostgreSQL publish signatures; their
  verification is a later step).
- `build_authorizations`: image `pdr-candidate/duckdb-d:1.5.6`, the Dockerfile SHA-256 once final, reviewed
  findings listed.
- Three scanner grants (24 h, the `tool-execution` grant pinning the DB snapshot), prepared immediately before
  an authorized run; approvals enabled only by a separate decision.

## 4. Equivalence

| Level | Where | Criteria |
|---|---|---|
| In-container (`selfcheck.py`) | `execute` job, after SG5, network none | version 1.5.6; source `069cc9f9`; the three extensions statically linked and loaded; autoinstall and unsigned off; empty extension directory; extension functions present; DuckLake write, snapshot, read back, time travel |
| Gate | `build` and `execute` jobs | SG1: zero Critical, zero KEV, every High triaged, DB under 24 h; compiled inventory with OpenSSL 3.6.5, curl 8.24.0, libpq 18.7, CRoaring named |
| Reproducibility | across the two jobs | equal image ID and artifact digest |
| A-23 rows INV-01/02, 03, 04, 05, 08/09, 19/20 | local campaign with the reference environment (doc 42 §2), the rebuilt wheel replacing the official one | identical results, no new normalization; DuckLake cross-reading both ways with the official 1.5.6; separate authorization |

DuckLake snapshot numbering in `selfcheck.py` (`version => 2`) is an assumption [H] checked on the first run.

## 5. Effort and next steps

- Done here [M]: driver (a)/(b) with tests; `lock_record.py` (reusable); sources list; `selfcheck.py`; this
  document.
- Remaining [E]: identity recording (about 30 min agent once authorized, plus two recordings); Dockerfile and
  inventory from the recorded identities (about 0.5–1 d); policy PR text; then the V1–V3 campaign of doc 57 §4.
- Reuse: `lock_record.py`, the driver changes and the sources format are provider-neutral.
