# ADR 0018: DuckDB: rebuilt 1.5.6 Python package with the pinned extensions compiled in (candidate)

Status: **Accepted as a candidate selection only** (owner decision in the A-26 phase 1.1 brief, 2026-12-16;
formalized in A-27 phase 1). It records alternative D of doc 51 as the main remediation candidate. It does
**not** authorize a build, a scan, an execution, a baseline change or a deployment. Source: A-26 phase 1
(doc 51, PR #20, merged as `067ce0d`).

Numbering: 0016 stays reserved for the preserved, unintegrated A-24a proposal "DuckDB extensions packaged in
the pipeline image" (branch `a24a-full-preserved`; cited by doc 43 and the release plan). 0017 is the HAPI 9
candidate. This ADR is an alternative to the A-24a proposal; whether it supersedes it is **not decided** here.
Neither text is overwritten.

## Decision (human, 2026-12-16)

- Alternative D (rebuilt DuckDB 1.5.6 package, extensions compiled in) is the **main remediation candidate**.
- Alternative C (official artifacts with a separate trust decision) stays a **contingency**, subject to a
  separate human decision on trust.
- Alternative B (a future official signed release with fixed components) is **monitored**.
- Trust-boundary alternative 1 stays; real approvals stay disabled; the zero Critical gate has no exception.
- `allow_unsigned_extensions` is never enabled; extension auto-install stays disabled.
- A24A-SIGN.R stays mandatory before any real approval, and SIGN.3 before anything runs.

## 1. Source identity
- duckdb-python tag v1.5.6 (`802a345bb627435d2a05d63cb74454fa98b60b5e`), submodule DuckDB `069cc9f9…` (v1.5.6).
- Extensions at the commits DuckDB v1.5.6 pins: httpfs `4bc690dba4496c765777a0269d48fdbaff7cdc11`,
  postgres_scanner `318dabb2474fc3789b0199301a2e661e19c1b4fc`, ducklake `ac7595b0a1305bea3d4cfaca763b0ce964c763a2`.
- No source patch to DuckDB or the extensions. Any patch needs a separate decision.

## 2. Dependencies (not pinned by this ADR)
- Chosen in phase 2 from current vendor and scanner evidence. Current documentary references (2026-12-15),
  not a claim of freedom from vulnerabilities: OpenSSL 3.6.5, curl 8.24.0, libpq 18.7, zlib ≥ 1.3.2, CRoaring
  from the chosen vcpkg baseline; brotli, zstd, lz4 identified, not assumed.
- vcpkg pinned by commit; overlay ports only where the baseline lacks the needed version, each with SHA-512 of
  the upstream source tarball.

## 3. Toolchain and hermetic build
- Digest-pinned builder image; compiler and CMake versions recorded.
- Fetch stage (network, hash-verified) separate from the build stage (no network).
- Extensions compiled in through DuckDB's extension configuration (`BUILD_EXTENSIONS` / out-of-tree configs),
  never loaded from files.

## 4. Reproducibility
- Two independent builds; wheel and shared object compared byte for byte, or every difference explained.
- SOURCE_DATE_EPOCH and path-prefix maps fixed; build log and environment hashed.

## 5. Package identity
- `duckdb.__version__` stays `1.5.6` where compatibility requires it (dbt-duckdb 1.11.0, Splink 5.0.0, locks).
- The distribution is still unmistakable: wheel hash, build metadata (local version label or a provenance
  record shipped in the wheel's `.dist-info`), SBOM and EEF provenance. Phase 2 evaluates whether a PEP 440 local
  label (`1.5.6+pdr.<n>`) is accepted by pip, dbt and the hash-locked requirements without breaking `==1.5.6` pins;
  if not, identity rests on the hash lock.
- No silent replacement by the official wheel: hash-locked install, index restricted, `--require-hashes`.
- No silent replacement of compiled-in extensions: `autoinstall_known_extensions=false`,
  `autoload_known_extensions` irrelevant (linked), empty read-only extension directory, signature checks kept,
  `allow_unsigned_extensions` never enabled; a runtime check that no extension is downloaded or loaded from file.

## 6. Native component inventory
- Per-port SPDX from vcpkg plus versions read from the built binary (OpenSSL string, curl build path, zlib
  string; libpq and CRoaring from the build inventory). The scanner receives these identities explicitly.

## 7. Trust model
- Not equivalent to DuckDB's signature. Trust rests on: pinned source identity, reproducible build, provenance,
  hash integrity, and the Security Gate decision (SG0–SG5).
- D must not bypass the gate: every input and the output are identified by hash before any SG decision.
- Sequence, using the stages of Security Gate 1.2.0 (`tools/security/gate/sg0_acquire.py` … `sg5_preexec.py`);
  each stage consumes the previous stage's output by hash, none needs its own approval, so there is no cycle:
  1. **SG0, acquisition:** every external input (duckdb-python and DuckDB sources, the three extension commits,
     the vcpkg commit, overlay-port source tarballs, the builder base image by digest) fetched by a
     download-only step and checked against an acquisition lock (HTTPS origin, size, SHA-256, authenticity
     level). Nothing is executed.
  2. **SG1, static inspection before any build:** the planned compiled-component inventory
     (`pdr.embedded-components/1.0`, from the pinned manifests and ports) and its scan records are inspected;
     a known Critical stops the plan before a build is spent.
  3. **SG2, controlled build:** static analysis of the builder Dockerfile and recipe, plus a build
     authorization in the trusted policy naming the exact Dockerfile/recipe SHA-256 and every `review`
     finding. The build runs only build tooling over the SG0 inputs, without network after the fetch; the
     output is quarantined and never run.
  4. **SG3, final image as data:** the image (`docker image save`) is evaluated without running it; the
     compiled-component inventory is read from the built binaries (strings, symbols, build manifests); the
     conventional and compiled-component scans run against the saved archive or SBOM. Running the scanner is
     its own authorization; the image itself is not executed.
  5. **SG4, signed authorization:** a signed record for exactly that image ID, bound to the SG0–SG3 records,
     SBOM, both scans and provenance. Requires A24A-SIGN.R and approvals enabled (both absent today).
  6. **SG5, pre-execution check** by the protected verifier (SIGN.3) immediately before any run. Only then can
     the equivalence and regression executions of §8 start; an authorization to test is not an authorization
     to deploy.
- Build, scan and execution are three separate authorizations.

## 8. Functional equivalence
- A-23 matrix rows and the regression plan of doc 51 §17, plus: cross-reading of DuckLake catalogs between
  official and rebuilt builds; Python ABI and distribution compatibility; image size; memory; start-up time;
  performance of relevant operations (recorded, not a benchmark claim); absence of runtime extension downloads;
  comparison of two independent builds. No new normalization; divergences go to the owner.

## 9. Portability
- Nothing GCP-specific in the package; usable by the AWS and Azure implementations only after they verify the
  artifact identity themselves. No equivalence or security claim transfers by name.

## 10. Maintenance and update strategy
- Triggers: vendor advisory for a compiled component, a new DuckDB 1.5.x (none expected), an upstream pin change,
  an official signed build with fixed components (then re-evaluate B).
- Each rebuild repeats §3–§8 and the gate; the recipe is versioned.

## 11. Reversibility
- The official 1.5.6 wheel and extensions remain the reference baseline (blocked for deployment by the gate);
  reverting means returning to that baseline, which keeps today's findings. No data-format change expected
  (same DuckDB and DuckLake source) [H]; confirmed by the cross-reading tests.

## Consequences
- Higher build and maintenance effort than an official artifact [E].
- Phase 2 needs its own brief; nothing runs before SIGN.3.
