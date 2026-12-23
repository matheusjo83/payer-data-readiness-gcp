# 58. R1 DuckDB D (offline): driver adjustments, recipe, pending identities, equivalence

Status: **offline; part 2 recorded** (2026-12-17). Part 1: driver adjustments (a) and (b). Part 2, authorized the
same day: download-only recording of the sources in two independent rounds, a read-only registry lookup, and the
Dockerfile, inventory generator, locks and draft specification. Nothing was extracted, installed, compiled or run. No environment, anchor or active policy changed. ADR 0018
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

## 6. Part 2 (2026-12-17): identities recorded, recipe written, contract gap

**Recording [M].** `lock_record.py` fetched 24 sources from their official origins, hashed and deleted each, in two
independent rounds (00:41 and 00:42Z): all 24 SHA-256 equal. Earlier rounds (00:34, 00:36, 00:38, 00:39Z) gave the
same hashes for every unchanged entry. Each hash an independent authority publishes matched: the SHA-512 in the
vcpkg port files (OpenSSL 3.6.5, zlib 1.3.2, CRoaring 5.2.3, lz4 1.10.0, curl 8.24.0), the vcpkg tool metadata,
and PyPI's SHA-256 for the 10 build wheels. Download size about 260 MB; USD 0.
**Correction (2026-12-23):** the 24 sizes in the lock add up to 341 MB (341,368,527 bytes); see doc 81 §12.

| Change from part 1's list | Reason | Version changed? |
|---|---|---|
| vcpkg archive by commit `9eec002d…` (tag object `5d4a3dc9…` of release 2026.10.16) instead of the tag URL | pin by commit | no |
| curl source from `github.com/curl/curl` (tag `curl-8_24_0`) instead of the curl.se tarball | the official vcpkg curl port 8.24.0 (commit `d1d642fb…`) is used **unchanged** as an overlay and expects that archive; its published SHA-512 matched | no (8.24.0) |
| added: vcpkg tree at `d1d642fb…`, port sources of OpenSSL, zlib, CRoaring, lz4, the vcpkg tool, 10 build wheels | dependency closure read from the pinned manifests (httpfs: openssl, curl; postgres_scanner: libpq with lz4, openssl, zlib; ducklake: roaring) | no substitution of any ADR version |

Versions chosen where the ADR leaves them open (owner review): build wheels at their current PyPI releases
(scikit-build-core 1.2.0, pybind11 3.1.0, setuptools-scm 10.3.4, vcs-versioning 2.6.0, packaging 26.4,
pathspec 1.1.1, setuptools 84.2.1, CMake 4.5.1, Ninja 1.13.2); vcpkg tool 2026-09-26 (named by the release).

**Bases [M], read-only registry lookup.** Builder `python:3.12-bookworm@sha256:d1f53c76…` (compilers, make, perl
from its buildpack base [H]); runtime `python:3.12-slim@sha256:5b5fe805…`, the same pin as the pipeline image.

**Recipe** (`candidates/duckdb-d/`, not built):

| File | Role |
|---|---|
| `lock.json` | the 24 SG0 lock entries (round 2), with SHA-256, SHA-512, size, provenance |
| `Dockerfile` | build stage runs `build.sh`; runtime stage installs the built wheel with `--require-hashes`, non-root, `selfcheck.py` as command. Static SG2: 0 block, 2 review (`indirect` build script, `pip-hashed`) |
| `build.sh` | offline: hash-locked build tools; sources unpacked from the verified archives; curl overlay unchanged; libpq overlay raised to 18.7 (two checked substitutions: version, SHA-512 from the lock); vcpkg asset cache keyed by SHA-512 with `x-block-origin`; prefix maps, fixed version; autoinstall and autoload off; wheel hash into the runtime requirement; inventory |
| `vcpkg.json`, `extensions.cmake` | baseline `9eec002d…`, OpenSSL 3.6.5 override; the three extensions from local source directories |
| `gen_inventory.py` | inventory from vcpkg SPDX plus the module's hash; a port without a CPE in the table keeps `cpe: null` (SG1 refuses) |
| `build-requirements.txt`, `assets.txt` | derived from the lock (tested) |
| `spec.draft.json` | the specification, **not loadable** (below) |

Assumptions for the first build [H]: the DuckDB variables (`DUCKDB_EXTENSION_CONFIGS`, `OVERRIDE_GIT_DESCRIBE`)
pass through duckdb-python's loader; the postgres_scanner libpq overlay patches apply to 18.7; the vcpkg curl port
patch applies; CRoaring's CPE (`roaringbitmap:croaring`) is constructed (no dictionary entry): owner decision.

**Contract gap (blocks a real run of any source-built candidate).** R0 and contract 1.2 assume the SG0
acquisitions are binaries present in the image: their hashes are the record's `components`, which SG3 checks in
the image, SG1 binds to the inventory, and SG4 requires every SG0 record to name. For R1 (and R2, R3) the
acquisitions are build **inputs** absent from the image, the component is the built module (hash known only after
the build) and the inventory is a build output. Under 1.2 SG4 would refuse the record (`stage_subject_mismatch`);
declaring SG0 `not_applicable` would drop the input binding. Nothing was relaxed. Proposal for an owner decision:

- contract 1.3: `artifact.inputs` (the SG0-verified acquisitions, bound by SG0 records) distinct from
  `artifact.components` (binaries in the image, hashed by SG3, bound by SG1); SG4 checks each set against its
  stage;
- `build_pipeline`: acquisitions with `image_path: null` are inputs; the inventory may be read from a declared file
  of the image archive, as data, and must name only binaries SG3 hashed;
- the specification moves to `security/candidates/duckdb-d.json` after that change.

## 7. Owner decisions of 2026-12-17 (after PR #37 opened)

**Dockerfile held out.** The `images` check refused PR #37 (`build_not_authorized`: a new Dockerfile without a
build authorization in the trusted policy), as designed. With the owner's authorization the file was removed from
the PR, not renamed or disguised. Identity kept for reintegration with its build authorization:

| Property | Value |
|---|---|
| Path | `candidates/duckdb-d/Dockerfile` |
| SHA-256 | `a5fd73416f02a395cba955ee29cdce78374c81ddfa56f309b1ac1314685c68ba` (1179 bytes) |
| git blob | `bf633de7305ec4a9b642505469ea1d36f0c2bf60` |
| Commit holding it | `89e6ee025b3a46a86dfb096462de122e4b2f2841` (PR #37 history) |
| Static SG2 | 0 block; review `indirect` (line 9), `pip-hashed` (line 14) |

**Approved:** vcpkg pinned by commit; curl from its official repository (the unchanged vcpkg port's source).

**Build wheels (reviewed, kept as locked).** Upstream pins no build versions (isolated builds resolve the latest
allowed); its constraints are scikit-build-core ≥ 0.11.4, pybind11[global] ≥ 2.6.0, setuptools_scm ≥ 8.0, CMake ≥
3.29, Ninja ≥ 1.10. Compared with the versions current at the 1.5.6 release (2026-09-27) [M, PyPI upload dates]:
6 of 10 are identical (pybind11 3.1.0, pybind11-global 3.1.0, setuptools-scm 10.3.4, pathspec 1.1.1, Ninja
1.13.2); newer here: scikit-build-core 1.2.0 (1.1.0), vcs-versioning 2.6.0 (2.5.0), packaging 26.4 (26.3),
setuptools 84.2.1 (84.0.0), CMake 4.5.1 (4.4.3). OSV query [M]: 0 advisories for each locked version; setuptools
84.0.0 had one (`GHSA-xmj3-9gf7-h52w`), fixed in the locked 84.2.1. They run only in the build stage and are not in
the runtime image; their effect on the binary is covered by the two-build comparison.

**CRoaring CPE: inferred, not confirmed.** No NVD dictionary entry exists; `cpe:2.3:a:roaringbitmap:croaring` is a
query key. The inventory marks it `cpe_status: "inferred"`. Limitation: CPE matching can only find advisories
filed under that key, and doc 51 §9 found 0 NVD entries and 0 repository advisories, so a clean scan of this
component proves little. Coverage plan, implemented with contract 1.3 (separate PR, approved): SG1 treats an
inferred CPE as **partially identified** (blocking) unless the scan record carries a supplementary advisory query
for that component (OSV by repository and version), whose result is bound like the other scans.

**Contract 1.3 approved** (separate PR after #37): inputs and final components distinct, no gate coverage reduced.
