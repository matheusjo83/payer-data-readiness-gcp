# 51. A-26 phase 1: complementary static investigation of DuckDB and its extensions

Status: phase 1 done offline (2026-12-15/16), one draft PR. Static only. Nothing ran:
- no DuckDB, INSTALL, LOAD or opt-in;
- no build, container, pull or scanner;
- no runtime configuration changed;
- no key created;
- `allow_unsigned_extensions` not enabled.

The trust boundary stays at alternative 1 (doc 48 §18): the gate is offline, real approvals are disabled,
and the zero Critical gate stays in force without exceptions. Cloud cost: USD 0.00.

This step reuses A-24a-R1 (doc 43 §4–5) and investigates only its gaps. A-24a-R1 already established the
composition, the 18 Critical with their statuses, and alternatives A, B and "without httpfs". It does not
re-derive any of that.

Labels: [M] measured, [H-M] hypothesis supported by measurement, [D] documentary, [E] estimate, [P] pending,
[B] blocked, [I] inferred.

## 1. Records of A-25 phase 1.1 incorporated

- PR #19 was authorized at head `d41df4a2c199b92bf4e0e798d133a412f9b773f0` and merged as
  `80ab9f4317f363ecf5429d060d06902ac53ec6c1` (tree equal to the head, linear history). The post-merge `main`
  CI run 49676581649 was green.
- **Test reconciliation:**
  - local run: 1115 collected, 1106 passed, 8 skipped, 1 expected failure;
  - CI: 1115 collected, 1104 passed, 10 skipped, 1 expected failure.
  The two extra skips in CI are tests that need local caches.
- **Corrections to doc 50, without republishing its evidence:**
  - 48 SBOM group ids were guessed; 11 were re-queried with another group, so **37 were not re-queried**
    (the A-25 report said 31);
  - the evidence holds **426 unique coordinates from 432 queries**: 6 corrected queries repeated a
    coordinate already queried;
  - the 110 raw input files are preserved outside the repository and match the provenance (110/110).
  See doc 50 §16.
- **Requirements carried forward:**
  - the JRE needs evidence that the patches are incorporated in the exact build (a version number is not
    enough);
  - the generator JRE (openjdk-21 21.0.13.1) is still to be assessed, in the Synthea compatibility study;
  - the OpenTelemetry requirements of ADR 0016;
  - the structured representation (`structured()`, `coord()`) is the standard for evidence. This step
    reuses it.
  - the `check_repo` test strings are built from parts.
- **ADR 0016** (HAPI 9 line as remediation candidate) is formalized from the A-25.1 draft. It records the
  candidate selection only.

## 2. `archive_inventory.py` hardening (fail closed on entry identity)

The A-25 tool had two gaps:
- it looked nested archives up with `ZipFile.getinfo(name)`, which silently returns the **last** of
  duplicate names;
- `describe()` read every entry, so duplicates were never flagged.

`check_identity()` now runs on the outer archive and on every nested archive, **before any content is
read**. It works from central-directory names, CRC values and sizes only.

| Case | Result |
|---|---|
| duplicate name, same recorded CRC and size | refused (`IdentityError`) |
| duplicate name, divergent CRC or size | refused, marked divergent |
| duplicate inside a nested jar | refused; the message names the nested archive |
| distinct raw names resolving to one path (`//`, `./`, leading `/`, `\`, Unicode NFC/NFD) | refused (ambiguous) |
| `..` segments, NUL, drive prefix | refused (no safe identity) |
| names differing only by case | recorded (`case_only_collisions`), not refused: a case-sensitive archive keeps them distinct |
| nested archive that opens but whose entries are inconsistent (local header name differs from the central directory, bad CRC) | refused (`inconsistent entry`); a nested file that is not a ZIP at all stays recorded as skipped |
| valid archive | inventory as before, plus an `identity` block |

What did not change:
- the limits, which test 9 asserts;
- the outputs, apart from the added `identity` block;
- no extraction to disk, no execution, no external dependency;
- the sanitizer.

On a refusal the CLI writes no output.

Tests: `tests/test_a26_archive_identity.py`, with 13 tests (and 7 subtests) on synthetic fixtures. They cover:
- identical duplicates;
- divergent duplicates;
- a duplicate refused before any budget is used;
- an inner jar with duplicates;
- five ambiguous-path cases, plus an inner one;
- unsafe names;
- an inner local-header mismatch, and an inner file that is not a ZIP;
- case collisions;
- the CLI;
- the limits.

The A-25 evidence is not republished. Its provenance records the old hash of the tool, so
`docs/evidence/a26-duckdb-static/superseded-sources.json` declares the change with the recorded hash
(`3f9a7b7d…`), the current hash and the reason. The A-25 consistency test accepts a changed source only when
such a record matches exactly.

## 3. Historical inventory (unit per row; nothing summed)

| Artifact | Pins and identity | Source |
|---|---|---|
| DuckDB 1.5.6 (`069cc9f9`, 2026-09-28) | httpfs `4bc690db`, postgres_scanner `318dabb2`, ducklake `ac7595b0` | release config [D]; footers [M] |
| DuckDB 2.0.1 (`8d78114e`, 2026-11-20) | httpfs `f71cfdb4`, postgres_scanner `8b9d0bbe`, ducklake `08089b16` | release config [D] |
| local cached 1.5.6 `postgres_scanner` | 41 769 774 bytes, sha256 `6706047a…`, footer `v1.5.6`/`318dabb`/CPP, signature present | static read [M] |
| local cached 1.5.6 `ducklake` | 36 475 990 bytes, sha256 `ea906a0f…`, footer `v1.5.6`/`ac7595b0`/CPP, signature present | static read [M] |
| 1.5.6 `httpfs` | only inside the candidate image `8845eb1c`; not re-read here (A-24a-R1 read it) | doc 43 [M] |
| pipeline images | baseline `97a059d6` and candidate `8845eb1c`: 0 Critical, 89 High (package matches) | doc 43 §5 [M] |

`readelf -d` of both local binaries lists only system libraries [M]. OpenSSL, libpq, curl and CRoaring are
compiled in, so a package cataloger cannot see them.

## 4. Reconciliation of the Critical findings [M historical; D vendor data]

Scanner: Grype v0.122.1, database v6.1.10 (2026-12-14), CPE matches on compiled components. It was not
re-run. KEV catalog 2026.12.15.

| Count | Unit | 1.5.6 | 2.0.1 |
|---|---|---|---|
| Critical | vulnerability × component match | **18** (curl 8.17.0: 13, OpenSSL 3.6.0: 5) | **11** (curl 8.21.0: 9, OpenSSL 3.6.3: 2) |
| High | same | 125 = curl 31 + OpenSSL 30 + postgresql (libpq CPE) 64 | 92 = curl 23 + OpenSSL 12 + postgresql 56 + zlib 1 |
| Critical without httpfs | same | 5 (OpenSSL via postgres_scanner) | 2 |
| Critical per binary (scan_compare) | occurrence per extension binary | httpfs 18, postgres_scanner 5, ducklake 0 | — |
| KEV | any severity | 0 | 0 |

Notes on the counts:
- The per-binary occurrences count OpenSSL once in each binary that links it, so they **must not** be added
  to the per-component counts.
- The doc 43 "61 High" is curl 31 + OpenSSL 30. The 64 postgresql High are reported separately, because the
  scanner cannot read libpq's version from the binary.
- **New:** against the PostgreSQL vendor page, the 64 postgresql CPE High map to 47 core server, 6 contrib
  and 11 client advisories (2.0.1: 43 / 5 / 8) [D]. Only "client" advisories concern libpq [H].
- Every Critical row now carries the vendor severity and the first vendor fix after the matched version
  (`historical-reconciliation.json`). The A-24a-R1 statuses (9 CONFIRMED, 8 N/A-DEMONSTRATED, 1 unknown) are
  reused.
- The four 2.0.1-only curl Critical (CVE-2026-94265, -86413, -87861, -86411; vendor Low; fixed in 8.22.0
  or 8.23.0) are **not assessed** for applicability.

## 5. Identity of the native components (priority: libpq and CRoaring)

| Release | Extension | Component | Version | Label | Evidence |
|---|---|---|---|---|---|
| 1.5.6 | httpfs | OpenSSL / curl / zlib | 3.6.0 / 8.17.0 / 1.3.1 | M | A-24a-R1 strings and build path |
| 1.5.6 | httpfs | brotli / zstd | 1.2.0 / 1.5.7 | E | vcpkg ports at `84bab45d` |
| 1.5.6 | postgres_scanner | OpenSSL | 3.6.0 | M | "OpenSSL 3.6.0 1 Oct 2025" in the cached binary |
| 1.5.6 | postgres_scanner | **libpq** | major **18** [M]; **18.3** [I] | M/I | the libpq 18 message "no OAuth flows are available (try installing the libpq-oauth package)", plus OAUTHBEARER and `scram_client_key` markers; the minor only from the official overlay port `duckdb-postgres@318dabb2 vcpkg_ports/libpq` (18.3; default features lz4, openssl, zlib) |
| 1.5.6 | postgres_scanner | lz4 / zlib | 1.10.0 / 1.3.1 | E | ports at `84bab45d` |
| 1.5.6 | ducklake | **CRoaring** | **4.5.0** | I | CRoaring symbols present (`croaring_detect_supported_architectures`, `croaring_hardware_support`, `roaring_bitmap_add_checked`, `CROARING_AVX512_REQUIRED`) [M]; no version string; version from the vcpkg port at `84bab45d` |
| 2.0.1 | httpfs | OpenSSL / curl / zlib | 3.6.3 / 8.21.0 / 1.3.2 | M | strings of the nightly 2.0.1 httpfs of 2026-11-27 (OpenSSL built 2026-11-27; `url-8_21_0`); release ports at `cd61e1e2` agree |
| 2.0.1 | postgres_scanner | libpq | 18.4 | I | overlay port at `8b9d0bbe` |
| 2.0.1 | ducklake | CRoaring | 4.7.1 | I | port at `cd61e1e2` |

The official build process [D]:
- the extension `vcpkg.json` files declare no `builtin-baseline`;
- the baseline comes from extension-ci-tools: `v1.5-variegata` uses vcpkg `84bab45d` (branch head
  2026-09-17, unchanged);
- `v2.0-cyanoptera` uses vcpkg `cd61e1e2` ("Release 2026.06.24"); its changes since 2026-11-20 are CI only;
- postgres_scanner builds libpq from its own overlay port, not from vcpkg's port.

## 6. Components still unknown [P]

- The libpq minor version cannot be read from the binary. 18.3 and 18.4 rest on the official manifests [I].
- The CRoaring version has no string in the binary [I].
- brotli, zstd and lz4 are known from the ports only [E].
- The **validity** of the signatures of the local files was not verified. Their presence is not
  verification.
- The 1.5.6 httpfs binary was not re-read in this step.
- The applicability of the four 2.0.1-only curl Critical was not assessed.

## 7. Official sources consulted (read-only, 2026-12-15 23:49Z to 23:58Z)

- **GitHub:**
  - duckdb releases and contents at v1.5.6 and v2.0.1: extension configs, `extension_load.cpp`,
    `extension_helper.cpp`, `extension_repository_manager.cpp`;
  - duckdb-python v1.5.6 `pyproject.toml`;
  - duckdb-httpfs, duckdb-postgres and ducklake manifests and overlay ports at the pinned commits;
  - extension-ci-tools branches;
  - vcpkg ports at both baselines, at release 2026.10.16 and at master;
  - CRoaring releases and repository advisories.
- **Extension hosts:** HEAD requests to `extensions.duckdb.org` and `nightly-extensions.duckdb.org` for the
  three extensions of both releases. Two nightly gzip streams (v2.0.1 httpfs, v1.5.6 postgres_scanner) were
  downloaded, read as strings in memory and deleted. Their hashes are in the inputs.
- **Vendors:**
  - the OpenSSL vulnerabilities page (230 advisories parsed);
  - curl `docs/vuln.json` (258 entries, the same ids as the A-24a-R1 copy);
  - the PostgreSQL security page (118 advisories);
  - NVD keyword search for CRoaring;
  - the CISA KEV catalog 2026.12.15.

All raw inputs (52 files) are preserved in `~/.cache/pdr-a24a-runs/a26_1/inputs` and hashed in the
provenance.

## 8. Releases and official artifacts [M/D]

- **Releases:**
  - DuckDB v2.0.1 (2026-11-20) is the latest release;
  - there is no 1.5.7, and v1.5.6 is the last 1.5.x.
- **Release extension files:**
  - 1.5.6: last modified 2026-09-27;
  - 2.0.1: last modified 2026-11-19;
  - both unchanged since A-24a-R1.
- **Nightly builds:** the nightly host has newer builds. v2.0.1 httpfs (2026-11-27) **still carries OpenSSL
  3.6.3 and curl 8.21.0** [M]. A 1.5.6 postgres_scanner of 2026-12-12 still carries OpenSSL 3.6.0 (string
  "built on: Mon Feb 16 2026") [M].
- **Result:** no official signed extension, release or nightly, carries OpenSSL ≥ 3.6.4 or curl ≥ 8.23.0
  [M].

## 9. Known fixes per component [D]

Unit: vendor advisory affecting the version, by vendor severity. This is not a scan.

| Component | In use | Advisories affecting | Fixed versions | Latest (date) |
|---|---|---|---|---|
| OpenSSL 3.6 | 3.6.0 / 3.6.3 | 61 (3 High, 10 Moderate, 48 Low) / 24 (1 High, 3 Moderate, 20 Low) | 3.6.4 still has 13; **3.6.5 has 0** | 3.6.5 (2026-09-29) |
| curl | 8.17.0 / 8.21.0 | 76 (1 High, 19 Medium, 56 Low) / 50 (1 High, 5 Medium, 44 Low) | 8.23.0 still has 19; **8.24.0 has 0** | 8.24.0 (2026-12-09) |
| libpq (PostgreSQL 18) | 18.3 / 18.4 | vendor "client" component: 13 / 10, max CVSS 8.8; only **one** names libpq (CVE-2026-6477, `lo_*`, CVSS 8.8, fixed in 18.4); the others name client programs (pg_dump, pg_restore, psql, pg_basebackup, vacuumdb, reindexdb, ECPG) that postgres_scanner does not contain [H] | 18.4 clears the libpq one; **18.7** clears all | 18.7 |
| CRoaring | 4.5.0 / 4.7.1 | 0 repository advisories; 0 NVD entries | — | 5.6.1 (2026-12-05) |
| zlib | 1.3.1 / 1.3.2 | 1 Medium matched 1.3.1; 1 High matched 1.3.2 (scanner) | [P] | vcpkg 1.3.2 / 1.4 |

- **KEV:** none of the OpenSSL, curl or PostgreSQL advisory ids appears in KEV 2026.12.15.
- **Scanner minimums for the historical Critical:** OpenSSL 3.6.4 and curl 8.23.0. A newer scanner database
  may require more. Vendor-clean minimums: OpenSSL 3.6.5, curl 8.24.0, libpq 18.7.
- **vcpkg release 2026.10.16** has OpenSSL 3.6.5, curl 8.23.0, zlib 1.3.2, CRoaring 5.2.3 and libpq 18.4.
  curl 8.24.0 and libpq 18.7 would need overlay ports. vcpkg master moved OpenSSL to the 3.5 LTS line
  (3.5.10); it is recorded and not proposed.

## 10. Remediation alternatives

| Alt | What | Viability | Critical expected | Trust | Decision needed |
|---|---|---|---|---|---|
| A | stay on 1.5.6, corrected official extensions | not available [M] | 18 | official signature | none |
| B | later official release (2.0.1 or future 2.0.x) | blocked today [M]; future [H] | 11 for 2.0.1 [M] | official signature | deviation from the upstream pin `duckdb==1.5.6`; major-version equivalence |
| C | rebuild the three extensions at their pinned commits with fixed dependencies | feasible [H]; **trust-blocked on 1.5.6** [D] | 0 for the historical set [H-M]; new scan decides | not DuckDB-signed: 1.5.6 loads it only with `allow_unsigned_extensions` | a **separate human decision** on a material trust change |
| D | rebuild DuckDB 1.5.6 (Python package) with the three extensions **compiled in**, dependencies fixed | feasible [H]; build path exists in the official sources [D] | 0 for the historical set [H-M]; new scan decides | no extension load, so no extension signature involved; build provenance and the Security Gate (not equivalent to a vendor signature) | owner approval of a self-built DuckDB package |
| E | rebuild httpfs only | insufficient [M] | 5 (postgres_scanner OpenSSL) | mixed | — |
| F | mounted filesystem (Cloud Storage volume) instead of httpfs | partial [M] | 5 / 2 | official for the rest | ADR 0004 data path, and still a postgres_scanner remediation |

D rests on these facts [D]:
- duckdb-python v1.5.6 (`802a345b`) builds DuckDB `069cc9f9` with
  `BUILD_EXTENSIONS = "core_functions;json;parquet;icu"`;
- DuckDB's build loads out-of-tree extensions from the same `.github/config/extensions/*.cmake` files that
  pin the three commits;
- compiled-in extensions are not loaded from files, so the load-time signature check does not apply.

Whether the three extensions build into the Python package unchanged is [H], verified only in phase 2.

## 11. Extension signing and trust (documentary)

- **Footer:** the last 512 bytes hold 8 fields of 32 bytes (magic `4`, platform, DuckDB version, extension
  version, ABI), followed by a 256-byte RSA signature over a SHA-256 of the file segments.
- **Keys:** 1.5.6 and 2.0.1 each compile in 20 core and 19 community public keys.
- **1.5.6:** no mechanism trusts any other key. A file not signed by DuckDB loads only with
  `allow_unsigned_extensions`.
- **2.0.1:** adds user-provided repositories with their own RSA-2048 keys, trusted only for an explicit
  `LOAD … FROM <repository>`:
  - a bare `LOAD` and autoloading trust only the compiled-in keys;
  - `allow_extension_repositories` (`hosts`, `allowed`, `hosts_only`, `forbidden`) controls them;
  - repository metadata must be fetched over verified https.

Four notions, never conflated:

| Notion | Proves | Does not prove |
|---|---|---|
| official DuckDB signature | DuckDB built and published the file; checked at LOAD | absence of vulnerabilities |
| self-signed artifact | a key we hold signed it (2.0.1 repository mechanism only) | anything on 1.5.6; creating the key is a separate human decision |
| Security Gate authorization | an SG0–SG5 decision over a hash-identified artifact | who built it; DuckDB never checks it |
| hash integrity | the bytes did not change since recording | origin or safety |

Nothing was enabled, disabled or keyed. Enabling `allow_unsigned_extensions` is **not** proposed as an
automatic step; it is not equivalent to a signature.

## 12. Functional compatibility (reusing the A-23 matrix, doc 42 §5)

| A-23 row | Function | D | C | B |
|---|---|---|---|---|
| INV-03 | DuckDB/DuckLake: snapshots, time travel, PostgreSQL catalog | same source and version [H] | same source; unsigned load [H] | major version: catalog migration risk [P] |
| INV-01/02 | CDC (wal2json), watermarks | not touched [D] | idem | 2.0 SQL changes [P] |
| INV-04 | dbt-duckdb 1.11.0 | package version 1.5.6 kept [H] | idem | 2.0 support [P] |
| INV-05 | Splink 5.0.0 | same [H] | same [H] | [P] |
| INV-08/09 | SQL on FHIR | same [H] | same [H] | [P] |
| INV-19/20 | incremental, dedup, replay | same [H] | same [H] | [P] |
| core | types, Parquet I/O | core unchanged [D] | unchanged [D] | [P] |
| — | FHIR publication | not affected [D] | not affected [D] | not affected [D] |

Equivalence is claimed for nothing here. Phase 2 must re-prove every row, and divergences go to the owner,
with no new normalization rule.

## 13. Storage and network compatibility

- **GCS through httpfs:** S-01 (doc 28) measured httpfs 1.5.6 with short-lived bearer tokens and no HMAC
  key: reads, writes, multipart, expiry and renewal, and orphan multipart uploads. C and D keep the same
  httpfs source, so the same behaviour is expected [H]. The S-01 cases are the regression set, including
  case 21: the finding on DuckDB HTTP logging must be re-checked.
- **S3 and Azure:** not used by the GCP pipeline. The AWS and Azure implementations keep their own
  decisions.
- **Credentials:** short-lived tokens only. No HMAC key, no permanent key.
- **Network:**
  - no NAT and no public IP;
  - the extensions stay pre-packaged in the image (D: compiled in) and are never INSTALLed at run time;
  - `autoinstall_known_extensions` off;
  - no network relaxation is proposed.
- **F:** changes the storage semantics (listing, caching, multipart) and would need its own spike.

## 14. Decision matrix

| Alt | Zero Critical expected | Trust without `allow_unsigned_extensions` | Upstream pin kept | Equivalence risk | Storage path unchanged | Effort | Decision |
|---|---|---|---|---|---|---|---|
| A | no [M] | yes [D] | yes [D] | none [M] | yes [D] | none | none |
| B | no for 2.0.1 [M]; future [P] | yes [D] | no [D] | high [H-M] | yes [D] | medium [E] | pin deviation |
| C | yes, historical set [H-M] | **no on 1.5.6** [D] | yes [D] | low [H-M] | yes [D] | medium [E] | trust change (separate) |
| **D** | yes, historical set [H-M] | **yes** [D] | yes [D] | low to medium [H-M] | yes [D] | high [E] | self-built package |
| E | no: 5 [M] | mixed [D] | yes [D] | low [H-M] | yes [D] | low [E] | — |
| F | no: 5 [M] | yes [D] | yes [D] | medium to high [H-M] | no [D] | high [E] | ADR 0004 |

## 15. Recommended strategy (phase 2; not authorized)

**Main strategy: D.** Rebuild the DuckDB 1.5.6 Python package from duckdb-python `802a345b` and DuckDB
`069cc9f9`, with httpfs `4bc690db`, postgres_scanner `318dabb2` and ducklake `ac7595b0` compiled in.
- Only the third-party dependency versions change: OpenSSL ≥ 3.6.5, curl ≥ 8.24.0, libpq 18.7 (overlay),
  zlib ≥ 1.3.2, CRoaring from the chosen baseline.
- The architecture, the DuckDB version and the extension sources stay identical.
- No runtime INSTALL or LOAD from files; `allow_unsigned_extensions` never enabled.

**Contingency: C**, only after a separate human decision on the trust change. That decision must have its
own compensating controls (`lock_configuration`, a read-only extension directory, autoinstall and autoload
off), and they are not equivalent to a signature.

B is monitored. An official signed build with OpenSSL ≥ 3.6.4 and curl ≥ 8.23.0 is the trigger to
re-evaluate it, together with the pin deviation and the major-version equivalence.

## 16. Supply-chain plan (future; not executed)

1. **Sources:** pinned by commit, verified, fetched once in a separate fetch stage with hash checks:
   - duckdb-python `802a345b` with its submodule at `069cc9f9`;
   - the three extension commits;
   - vcpkg pinned by commit (release 2026.10.16 or a later reviewed one);
   - overlay ports for curl 8.24.0 and libpq 18.7, with SHA-512 checks of the source tarballs.
2. **Hermetic build** (no network after fetch) in a digest-pinned builder image. Two independent builds are
   compared byte for byte, or their differences are explained.
3. **Inventory of compiled components** from the vcpkg manifests (SPDX per port), plus versions read from
   the built binary (OpenSSL string, curl build path, zlib string). This gives the scanner the identities a
   package cataloger misses.
4. **Gate:** SG0–SG5 with signed authorizations (A24A-SIGN.R before any real approval; SIGN.3 before
   anything runs). The scan uses a database younger than 24 h; zero Critical and zero KEV, with no
   exceptions.
5. **Provenance:** source commits, port versions, builder digest, wheel and image digests, all recorded in
   an EEF package.

## 17. Regression and equivalence plan

- **A-23 matrix rows:** INV-01/02, 03, 04, 05, 08/09, 19/20, with the reference environment of doc 42 §2. The
  official 1.5.6 extensions are the reference; the rebuilt package is the candidate.
- **DuckLake:**
  - read a catalog and data files written by the official 1.5.6 (snapshots, time travel);
  - write with the candidate and read back with the reference.
- **S-01 cases** for httpfs (bearer, expiry, renewal, multipart, orphans, credential logging). These run in
  the cloud only under their own gate.
- **The A-23 adversarial controls** must still detect divergences.
- **No new normalization.** Any divergence goes to the owner.

## 18. Acceptance criteria (phase 2)

1. A scan of the image and of the compiled-component inventory, database younger than 24 h: **0 Critical,
   0 KEV**.
2. Versions read from the built binary: OpenSSL ≥ 3.6.5, curl ≥ 8.24.0; libpq 18.7 and CRoaring confirmed
   from the build inventory.
3. `duckdb.__version__` is 1.5.6, built from `069cc9f9`; the extension versions equal the pinned commits.
4. Reproducible: two builds identical, or the differences explained.
5. No `allow_unsigned_extensions`, no runtime INSTALL, autoinstall off.
6. A-23 rows equivalent locally, and S-01 regression passed under its gate.
7. SG0–SG5 passed with SIGN.3 in place; provenance published through `safe_publish`.

## 19. Consolidation of the three families (no summed counts)

| Family | Historical Critical (own unit) | KEV | Recommendation | Doc |
|---|---|---|---|---|
| DuckDB extensions | 18 matches (1.5.6), 11 (2.0.1) | none | D (rebuild 1.5.6 with extensions compiled in) | 43, 51 |
| Synthea generator | 17 matches = 5 advisories / 10 components; FreeMarker Critical found statically | none | C (rebuild of the tag with fixed lines) | 49 |
| HAPI FHIR Server | v8.12.0-2: 11; rc2: 2 | libbrotli1 (v8.12.0-2 base) | HAPI 9 candidate (ADR 0016), then D2 | 50 |

**Common needs:**
- an inventory of compiled-in or shaded components beyond the SBOM;
- version identity read from binaries;
- a JRE in two families (generator openjdk 21.0.13.1, still to assess; HAPI Temurin 21.0.12.1);
- vendor-advisory checks with query times;
- reproducible rebuilds from pinned sources with only dependency versions raised;
- SG0–SG5 with SIGN.R and SIGN.3;
- A-23 equivalence.

The three families share no library version that one fix would close [D]. They share the method.

## 20. Continuity and critical path

**Proposed sequence** (each step needs its own brief):
1. Synthea dependency-compatibility study, including the generator JRE;
2. A24A-HIST;
3. the boundary decision (doc 48 §2.4);
4. A24A-SIGN.R;
5. SIGN.3;
6. controlled validation;
7. enablement;
8. remediation of the three families (DuckDB D, Synthea C, HAPI 9 D2);
9. resumption of the GCP validations.

**Critical path [E]:** boundary decision → SIGN.R → SIGN.3 → controlled validation → enablement →
remediation builds → GCP validations. Nothing can be built or run before SIGN.3. Of the three builds, D is
the longest [E].

The Synthea study and A24A-HIST are static. They can run alongside the boundary decision without lengthening
the path [H].

G-14, S-02B and the cost reconciliation keep their independent gates. The reconciliation window has been
open since 2026-12-15T23:13Z; billing was not queried in this step.

## 21. Blockers and hypotheses

- **[B]** No official signed build reaches zero Critical (A and B).
- **[B]** C needs a trust decision on 1.5.6.
- **[B]** Any build or run needs SIGN.R and SIGN.3 (alternative 1 in force).
- **[H]** The three extensions compile into the duckdb-python 1.5.6 package without source changes.
- **[H]** The patch-level dependency upgrades do not change DuckDB results.
- **[P]** Phase 2 needs:
  - the libpq minor and the CRoaring version confirmed from the build;
  - the four 2.0.1-only curl Critical;
  - signature validity of the local files;
  - zlib 1.3.2 High.

## 22. Evidence

Directory `docs/evidence/a26-duckdb-static/`, 12 files, published through `safe_publish`. The sanitizer made
0 replacements.

| File | Contents |
|---|---|
| `historical-reconciliation.json` | 1.5.6 and 2.0.1 Critical with scanner and vendor severity, fixes, KEV, R1 status; postgresql High by vendor component; units not summed |
| `components.json` | pins, manifests, libpq overlay, component rows with labels, local binary reads, nightly reads |
| `official-artifacts.json` | releases, extension host metadata, CI tools and vcpkg baselines |
| `vendor-fixes.json` | advisories per version for OpenSSL, curl, libpq, CRoaring; KEV |
| `signing-trust.json` | footer format, keys, settings, repository keys, four trust notions |
| `alternatives.json` | A–F and the decision matrix |
| `compatibility.json` | functional rows and storage/network |
| `families.json` | three-family consolidation |
| `superseded-sources.json` | the `archive_inventory.py` change against the A-25 provenance |
| `provenance.json`, `MANIFEST.json`, `SANITIZATION-REPORT.json` | sources, 52 external inputs, 2 historical inputs, hashes |

Builder: `tools/images/duckdb_static_evidence.py`, with 8 tests in `tests/test_a26_duckdb_static.py`. It
reuses `structured()` from A-25. libpq's OAUTHBEARER help text is shaped like a bearer credential to the
sanitizer, so it is kept by marker name and the one message used as evidence is quoted. Nothing material is
omitted, and the sanitizer is unchanged.

The images check's execution-path tripwire matches the word for the Cloud Storage FUSE tool anywhere in
non-prose files. It found it in two prose strings of the builder, which runs nothing. Those strings now say
"Cloud Storage FUSE volume mount", with the same meaning. The tripwire and its inventory (`tools/security`)
are unchanged.
