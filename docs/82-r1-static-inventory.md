# 82. R1: static inventory, proposal D5, SG1 diagnostics and progress metric

Status: **draft PR, documentation only**. Authorized by the owner on 2026-12-23 (doc 05, "R1 inventory"), from `main` `5a5dbf9`.
The 24 archives of the lock and `database-connector` were downloaded and read as data. Nothing was run, installed or built. The recipe,
policy 1.5.4, anchor sequence 11, verifier 1.11.0, the workflows and the absence of grants are unchanged. **R1 stays blocked.**

Labels: [M] read or measured; [E] estimate; [H] hypothesis, to be shown by a real build. Machine-readable data:
[inventory.json](evidence/r1-inventory/inventory.json).

**Update 2026-12-23:** merged as `419c9d7` (PR #64). D5, D6 and D7 approved with conditions (doc 05). For D5, only the draft of [ADR 0020](adr/0020-evidence-for-version-matches.md)
was authorized, and rule A stays in force. The options of §1 are compared in [doc 83](83-duckdb-options.md). The metric of §8 was adopted by the owner.

**Correction 2026-12-30:** §1 expected SG1 to refuse R1 with its short inventory [H]. An offline test with synthetic scans shows the opposite: with that inventory and a scanner that does not associate the CVE with `duckdb`,
SG1 **passes** ([doc 104](104-resumption-analysis.md) §1). The gate is to be corrected before any candidate advances.

## 1. Main result: DuckDB 1.5.6 contains a known exploited flaw

- DuckDB 1.5.6 has its own copy of **Brotli 1.1.0** [M]. CVE-2026-111497 (CVSS 9.8) affects it and is in CISA's list of exploited flaws since
  2026-10-27. NVD also lists **DuckDB itself, up to 2.0.0** [M].
- The flaw is in the Brotli decoder, and DuckDB calls that decoder to read Parquet files compressed with Brotli
  (`extension/parquet/column_reader.cpp`) [M]. A crafted file could reach it [H].
- **SG1 should refuse R1 as designed today**, even with the current short inventory: that already names DuckDB 1.5.6, and the scanner reads NVD's
  data [H until a real scan]. The gate allows no exception for Critical or exploited findings. This is the gate working as intended.
- DuckDB fixed it in 2.0.1. For 1.5 there is only an [open pull request](https://github.com/duckdb/duckdb/pull/29389) from an outside contributor;
  the 1.5 branch has no fix, and the [release calendar](https://duckdb.org/release_calendar) shows no 1.5.7. Support for 1.5 ends in March 2027 [M].
- **Beyond R1:** the pipeline image of v0.4.0 uses the official DuckDB 1.5.6, so it has the same copy. Earlier scans did not see it because it is
  compiled in. That image reads synthetic files made by the project itself and is not deployed, which limits the exposure but does not remove the flaw.

**Options (new decision, D6):**

| # | Option | For | Against |
|---|---|---|---|
| 1 | Wait for an official 1.5 release with the fix | keeps the version pinned upstream and all equivalence work | no date; support ends in about two months |
| 2 | Apply DuckDB's own fix (`46fc9a0fc6`) to 1.5.6 | small; keeps the version | ADR 0018 §1 forbids patches without a separate decision; NVD matches by version, so SG1 refuses anyway unless D5 rule B is adopted |
| 3 | Move to DuckDB 2.0.1 or later | has the fix; supported until 2027-10-22 | differs from the version pinned upstream; dbt, Splink, DuckLake and all equivalence cases must be shown again; its Brotli copy still calls itself 1.1.0, so rule B is needed too |

**Recommendation:** keep R1 on hold, follow option 1, and authorize an **offline study of option 3**, since 1.5 is close to the end of its support.
No window should be opened for R1 now. The probe run for GATE-PIN and V2.5 (doc 81 §9) does not depend on this.

## 2. Origin of the inputs

| Check | Result [M] |
|---|---|
| Size, SHA-256 and SHA-512 of the 24 items | all equal to the lock; 341,368,527 bytes |
| Commit recorded inside the 13 GitHub archives | all equal to the expected commit |
| Content against the official Git tree of the commit | 10 of 13 identical. curl (4 files) and lz4 (25) differ only in line endings. OpenSSL: 5,889 files equal, 61 left out of the archive by the project itself |
| `database-connector` | 168,707 bytes, SHA-256 `75183a89b801ce7a172594580665ce321684e6831dbb632d8770be94b166e07b` |
| Link of the submodule | the tree of `duckdb-postgres` at `318dabb2` points to `0a8505f775dae7bb30edd37f848d5975bf72884e`, the same commit recorded in the archive |
| Unsafe paths | none absolute or with `..`; the 5 symbolic links were not extracted |

GitHub does not show a verified signature for the commits of `duckdb-postgres`, `database-connector`, OpenSSL, zlib and CRoaring. Their origin rests on
HTTPS, the commit and the hashes.

## 3. Libraries really used

Method: the build files were read, and the `#include` lines were followed from every compiled source. Conditions were ignored, so the result is an
**upper bound**; the build must confirm it (§5).

Of the 30 folders of `third_party`, **27 are used**: 18 compiled and 9 only as headers. **Three are not used:** `catch`, `imdb` and `snowball`.
Doc 81 did not list these, also compiled in: **ICU 66.1** (inside `extension/icu`, with a copy of double-conversion), **pybind11 3.1.0**, and
`database-connector` (two source files plus headers).

The control column says whether the OSV database returned some known flaw of the same project. Without that, an empty answer proves nothing.

| Library | Version | Control | Known flaws for that version [M] |
|---|---|---|---|
| **brotli** | 1.1.0 | yes | **1 Critical, exploited** (§1) |
| **mbedtls** | 3.6.4 | yes | 13: 4 Critical, 4 High |
| **httplib** (headers) | 0.27.0 | yes | 12: 1 Critical, 8 High |
| **thrift** | not established; some files equal those of 0.13.0 to 0.14.2 | yes | 25 if 0.13.0: 5 Critical, 18 High, many for other languages |
| **icu** | 66.1 | yes | 1 High, CVE-2020-10531; **the overflow check is present in this copy** |
| fmt, lz4, miniz, yyjson, zstd | 6.1.2, 1.9.4, 2.0.8, 0.9.0, 1.5.6 | yes | none |
| snappy | 1.1.7 with GCC, 1.2.1 with Clang (both are in the folder) | yes | none for 1.1.7 |
| jemalloc, utf8proc | a commit after 5.3.0 (`a25b9b8b`), 2.9.0 | **no** | none, but not demonstrated |
| re2 | not established | **no** | not known |
| concurrentqueue, fast_float, fastpforlib, fsst, jaro_winkler, pcg, pdqsort, ska_sort, skiplist, tdigest, vergesort (11) | not established | **no** | not known |
| hyperloglog, libpg_query, parquet (3) | none: code absorbed or generated by DuckDB | not applicable | not known |
| pybind11 | 3.1.0 | **no** | not known |

Points that matter for the scan:

- **One name is not enough.** NVD files Mbed TLS under two names: 3 flaws under `arm` and 10 under `trustedfirmware`, among them the four Critical ones.
  OSV returned none for 3.6.4. An inventory with a single identifier would have looked clean.
- Mbed TLS: the four Critical ones concern TLS sessions and finite-field Diffie-Hellman. The copy has 22 source files, and none of those
  modules (`ssl_tls`, `dhm`, `psa_crypto`) is there [M].
- httplib: the Critical one is described for the server. DuckDB uses only the client, but the function may be shared [H].
- Thrift: two of the five Critical ones are for the C library, which is not here [M]. Two are for C++ and one does not say; they need study.
- Most copies were changed by DuckDB, at least in names. Only ICU (428 of 815 files) and Mbed TLS (46 of 120) have a
  large share of files identical to the original project.

lz4 will be in the module twice, DuckDB's copy and the one vcpkg builds for libpq. They are separate lines, as doc 81 §6 proposed.

## 4. New problems in the recipe

Found by reading the source. Numbering continues doc 81 §2. Nothing was changed.

| # | Problem | Evidence | Proposed solution |
|---|---|---|---|
| 11 | The three extensions are registered but **not linked** into the Python module | [M] `duckdb_link_extensions` links only the names in `BUILD_EXTENSIONS`; the recipe uses `DUCKDB_EXTENSION_CONFIGS`. The failure would probably appear only when the module is imported [H] | link them from `extensions.cmake`, with a deferred CMake call, without touching DuckDB. Not through `BUILD_EXTENSIONS`: that reads the official files, which download by Git |
| 12 | The static `postgres_scanner` **does not link libpq** | [M] its build file links libpq only to the loadable version | the same deferred call finds and links libpq and OpenSSL. curl and CRoaring may need it too [H] |
| 13 | The Python build **refuses the source archive** | [M] `build_wheel` stops with "Not in a git repository nor in an sdist" | create the two files that mark a source distribution, `PKG-INFO` and `duckdb_version.txt`, the latter with the full version `v1.5.6-0-g069cc9f9b5`; without the commit, the self-check fails |

So **the current recipe could not have worked**, and a run would have been spent to learn it. Points of doc 81 now answered [M]:

- #1: `database-connector` is required (two source files); its origin is confirmed (§2).
- #2: confirmed by reading the patch: it adds only `mode skip` to a test.
- #5: the libpq port does ask for Flex, Bison and Perl.
- The 12 libpq patches made for 18.3 **apply without conflict to 18.7**, in the port's order. The curl port's patch applies to 8.24.0. As a control, a
  patch of another project was refused. That they compile is still [H].

## 5. D5: proposal for the embedded libraries

**What decides if a library is accepted:** a reviewed table with name, version, proof file, **all** known identifiers, folder hash and whether
DuckDB changed it. The build records the files really compiled and included (from Ninja's dependency data, because DuckDB joins many files before
compiling them). Any folder used and not in the table, or the reverse, refuses.

| Group | Libraries | Proposed treatment |
|---|---|---|
| 1. Version and control known (10) | brotli, fmt, httplib, icu, lz4, mbedtls, miniz, snappy, yyjson, zstd | normal scan, with every identifier of the project. Critical and exploited block; High needs triage |
| 2. Version unknown, control exists (1) | thrift | establish the version by comparing public Git hashes of more versions; until then, **blocks** |
| 3. Version known, no control (3) | jemalloc, utf8proc, pybind11 | one dated record for each: NVD, project advisories and commits after the version. **Blocks** until the owner approves that record |
| 4. Neither (12) | re2 and the 11 of the table in §3 | first try to find the original commit; then the same individual record, saying what is not known |
| 5. DuckDB's own code (3) | hyperloglog, libpg_query, parquet | identity is DuckDB's commit plus the folder hash; flaws of the original project are searched and recorded |

There is no collective acceptance: 3 + 12 + 3 = **18 individual records**. `database-connector` and the three extensions follow group 5, by their own
commits. `relevant: false` is never used.

**The harder question: Critical flaws in code that is not there.** With the complete inventory, the version alone would report 11 Critical flaws: 1 in
Brotli, 4 in Mbed TLS, 1 in httplib and up to 5 in Thrift. Some cannot apply. The gate has no way to say so.

| Rule | What it means | Assessment |
|---|---|---|
| **A. No change** | every match by version blocks | simplest; R1 stays blocked even after Brotli is fixed, because Mbed TLS would still block |
| **B. Proof per finding** | the owner may approve one finding at a time, only when (1) the vulnerable file is **absent** from the files the build recorded, or (2) the file is **identical** to the project's official fix. For exploited flaws only (2) is valid | makes R1 possible; needs an ADR, a new verifier version, anchor and tests |

**Rule B changes the present rule that Critical has no exception, and is presented as such.** Its limits: "the code is there but we do not call it" is never
accepted; each proof is tied to the CVE, file hash, DuckDB commit and an expiry date; any change cancels it. **Recommendation:** authorize only the
draft ADR of rule B, for a decision with the exact text in view. Until then, rule A is in force.

## 6. Conditions of D1 and D2

**D1, UBI 10 with Python 3.12**

| Condition | State |
|---|---|
| Licence | [M] Red Hat [states](https://catalog.redhat.com/en/software/base-images) that UBI is freely redistributable under the UBI EULA. The text of the EULA goes with the image if it is ever published |
| Available by digest | [M] `sha256:137747497384b73e…` (list) and `sha256:cf90d2036c23…` (amd64) answer without login. To be chosen again before the policy PR |
| Compatibility | [H] C library newer than the builder's; only the build and the self-check show it |
| Real scans | **pending**, with the positive control of doc 81 §3 |

**D2, OpenSSL 3.5 LTS**

| Condition | State |
|---|---|
| Corrected version | **3.5.10** is the latest [M]. 3.5.11 is not released; it will fix CVE-2026-120664, rated Low by OpenSSL but 7.5 in another assessment shown by NVD, so it may need triage |
| curl 8.24.0 | [M] asks for 3.0.0 or later, and has code for 3.5 |
| libpq 18.7 | [M] asks for 1.1.1 or later |
| httpfs, and httplib inside it | [M] httpfs uses the current cipher functions and no removed engine; httplib asks for 1.1.1 or later |
| Port | [M] **already in the lock**: the second vcpkg tree (`d1d642fb`) has the 3.5.10 port. Only the OpenSSL source changes; `d7174ea7ca` is not needed |

This is compatibility of requirements. Compiling and running are still to be shown.

**D3** is recorded in docs 57 and 81: V3.7 approved for future runs, with three independent and identical builds. V3.1 keeps its text and history.

## 7. SG1: saying what was refused, without weakening the gate

Today a refusal says "N unique". The findings are known at that moment but discarded.

**Proposal: after the decision is taken, print the list of what caused it.**

| Aspect | Rule |
|---|---|
| Content | only public data: reason, CVE or advisory ID, package, version, severity, exploited or not |
| Format | one line each; exploited first, then Critical, High and unknown; at most 200 lines, and the total is always shown |
| Hostile text | ID and package must match a strict pattern; if not, `<invalid>` is printed and still counted. No descriptions, links, paths or scanner text |
| Decision | computed **before** the list and never read from it. An error while printing leaves the refusal as it is |
| No authority | the list has its own schema and says `authorizes: false`; SG4 must refuse it if presented as a record |
| Exit | the stage still fails; no image, record or approval text is published |

- **Tests required:** the same decision with and without the list, for every reason; hostile names; more than 200 findings; a forced error while printing;
  SG4 refusing the list; no list when SG1 passes.
- **Rejected:** a mode that continues after the refusal; publishing the scanner's whole output; more text in the present message, which is cut at 1,500
  characters and could hide the most serious items.
- A file for download would be easier to use, but needs a workflow change by the owner. It can come later.
- It changes `sg1_inspect.py` and `build_pipeline.py`, both pinned: new verifier version and anchor, in the same PR as doc 81 §10, order 2.

## 8. Global progress metric

**Recalculated on 2026-12-23** with the same rules: stage E is at 13 of 20 and the total at about **45%** ([doc 96](96-policy-1-5-8-window-d-closed.md) §6). The table below is the first calibration. Counted again on 2026-12-31: 44.8, unchanged, with offline work apart from operation ([doc 111](111-pause-and-resumption.md) §3).

**No earlier global metric was found** in the documents or in the records of previous sessions, so this is a first calibration, not a comparison.

Rules: each item is done (1), partial (0.5) or not done (0), and counts as done only with the evidence in the table. A merged PR adds nothing by itself. Offline
evidence never counts for an item that needs operation. The weights are a judgement [E]; the counts can be checked [M].

| Stage | Weight | Criterion that can be checked | Count | % | Points |
|---|---|---|---|---|---|
| A. Foundation | 5 | items of v0.1.0 (doc 04) | 11 of 11 | 100 | 5.0 |
| B. Infrastructure and controls, offline | 10 | items of v0.2.0 | 19 of 19 | 100 | 10.0 |
| C. Adapters, offline | 10 | items of v0.3.0; S-01, S-02 and S-03 partial | 10.5 of 12 | 88 | 8.8 |
| D. Life cycle and evidence | 10 | items of v0.4.0; S-02 partial, reconciliation pending | 4.5 of 6 | 75 | 7.5 |
| E. Security gate in real operation | 10 | V1.1 to V1.5, V2.1 to V2.5, V3.2 to V3.7, GP.1 to GP.4 | 8 of 20 | 40 | 4.0 |
| F. Accepted images: DuckDB, HAPI, generator | 15 | for each: line decided in an ADR, recipe complete, built in the gate, accepted by the gate, equivalence shown | 2 of 15 | 13 | 2.0 |
| G. Functional equivalence, local | 10 | applicable rows of the matrix shown equivalent (doc 42) | 8 of 28 | 29 | 2.9 |
| H. GitHub configuration | 5 | items of v0.6.0; environments and ruleset active | 1 of 3 | 33 | 1.7 |
| I. Cloud preparation | 10 | items of v0.7.0; spikes partial | 0.5 of 9 | 6 | 0.6 |
| J. Cloud campaigns | 12 | items of v0.8.0 | 0 of 8 | 0 | 0.0 |
| K. Final release | 3 | v1.0.0 published | 0 of 1 | 0 | 0.0 |
| **Total** | **100** | | | | **42** |

- **Reading:** about **42%**. Work that can be finished offline (A to D) is at 89%; what needs operation, accepted images, equivalence or cloud (E to K) is at 17%.
- With equal weights for the 11 stages the total would be 44%, so it does not depend much on the weights chosen.
- Item 0.1-11 is still shown as "blocked" in doc 04, but the public repository and the protection of `main` exist; it counts as done.
- This document adds no points. The finding of §1 may delay stage F, and with it G and J.
- **Use:** recalculate when a stage changes. A change of weight or criterion must be stated, with the previous total recalculated for comparison.

## 9. Next steps and decisions

| # | Decision | Recommendation |
|---|---|---|
| D5 | Treatment of the embedded libraries (§5) | approve the five groups; authorize only the **draft ADR** of rule B |
| D6 | Way forward for DuckDB (§1) | hold R1, follow the official 1.5 fix, and authorize the offline study of 2.0.1 |
| D7 | SG1 diagnostics (§7) | approve the design, to be implemented in the gate PR |

The order of doc 81 §10 stays, with one change: the **recipe PR waits for D6**. The gate changes and the probe run can go ahead, each with its own authorization.

## 10. Limits of this review

- Static reading. Linking, symbol conflicts, reproducibility and behaviour are shown only by a build.
- Flaws were searched in NVD and OSV on 2026-12-23, by version. It is not a scan, and "none" does not prove absence. Some NVD product names were not
  confirmed in its dictionary, so the OSV control is the evidence of coverage.
- For the comparison of versions, only file hashes of public Git trees were read, with no further download of source.
- Doc 81 §6 said the versions were unknown; this document answers it. Doc 81 §4 proposed taking the OpenSSL port from `d7174ea7ca`; §6 above replaces that.
