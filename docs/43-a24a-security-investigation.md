# 43. A-24a: blocked DuckDB extension packaging, process deviation, security investigation and independent deliveries

Status: A-24a (2026-12-14) stopped at the security gate; A-24a-R1 (investigation, no execution) and
A-24a-R2 (preservation and selective integration) by the owner. **No security exception exists. The
zero-Critical gate is unchanged.** Nothing here ran on GCP.

Labels: [M] measured, [E] estimate, [H] hypothesis, [P] pending, [I] static inspection.

## 1. What happened and what is integrated

A-24a packaged the DuckDB extensions `ducklake`, `postgres_scanner` and `httpfs` (DuckDB v1.5.6,
linux_amd64) in the pipeline image, hash-locked the runtime dependencies (the
`dbt-core-experimental-parser` wheel by URL and SHA-256), wrote a semantic comparator of the CDC
checkpoint and a manual integration workflow. The separate scan of the components compiled into the
extension binaries found 18 Critical and 61 High findings; the candidate image therefore fails the
gate. The owner refused exceptions (A-24a-R1) and approved a segregation (A-24a-R2).

| Branch | Head | Content | Published |
|---|---|---|---|
| `a24a-full-preserved` | `c307195` | the complete A-24a work, including everything blocked | no (local only) |
| `runtime-supply-chain-offline` | `c307195` | same commit (original work branch) | no |
| `a24a-independent-offline` | this pull request | A-23.1 records, checkpoint comparator, complementary scan analysis, this record | yes |

Integrated here: the A-23.1 records; `tools/equivalence/checkpoint.py` and
`tools/equivalence/adversarial_checkpoint.py` with offline tests (§2); `tools/security/scan_compare.py`,
rewritten to read previously produced artifacts only (§5); this document and doc 44 (proposals).

Blocked and kept only on the preserved branch: the candidate Dockerfile, the extension lock,
`runtime/pdr_step/duckdb_extensions.py` and the related `contract.py` check, `tools/images/extension_tests.py`,
the `pipeline.py`, `extract.py`, `matrix.py` and `matrix_spec.json` changes (B-CDC-CHECKPOINT in the
campaign), ADR 0016 and the ADR 0006 note, the manual integration workflow, `requirements.lock` and
`pins.py`, `supply_chain.py`, and the `build_and_scan.py` options of the workflow.

Images kept locally [M]: `pdrgcp/pipeline:a24a-baseline` = `97a059d6a81a…` (1 002 000 399 bytes);
`pdrgcp/pipeline:a24a-candidate` = `8845eb1c888a…` (1 137 401 404 bytes, blocked). The default tag
`pdrgcp/pipeline:0.3.0-local` was moved back from the candidate to the baseline on 2026-12-14 ~23:31Z:
**a preventive measure so that no default tool selects the blocked image, not a security approval of
the baseline.** The baseline is not run because of it.

## 2. CDC checkpoint comparator (offline, not wired into the campaign)

Upstream (`ingestion/cdc_legacy.py`) keeps one row per slot in `bronze._cdc_state`: `snapshot_lsn` (the
slot's creation LSN, carried as `_lsn` by every snapshot row) and `last_commit_lsn` (commit LSN of the
last transaction read in the last batch with changes). The slot advances also past empty batches, so
checkpoint ≤ confirmed flush ≤ current WAL. Comparison criteria:

- Absolute LSNs are never compared across instances. Each side becomes a descriptor of order and
  equality relations: snapshot boundary (snapshot rows vs rows at the snapshot LSN), rank of the
  snapshot LSN, events before/after the checkpoint, checkpoint position (at or after the last applied
  event, before it, at snapshot with no events), watermark vs checkpoint, relation to the slot and to
  the source WAL, pending changes, and whether a replay changed the checkpoint (absolute equality only
  within one side).
- Missing or null evidence is `unknown`, never an invented position; an unknown field on either side,
  a required field unknown on both, or the checkpoint absent on both gives **inconclusive**.
- A known field that differs, or an upstream invariant broken only on the candidate, gives
  **divergent**; otherwise **equivalent**.
- 14 simulated adversarial scenarios (ahead, behind, wrong snapshot, absent, event not applied,
  replay that changes state, other instance with equal relations, different commit gap, equal final
  state with a wrong checkpoint, missing anchors, nulls): 8 divergent, 2 equivalent, 4 inconclusive,
  all as expected [M, simulated]. The A-23 adversarial set and its evidence are unchanged.

**B-CDC-CHECKPOINT is not formally validated by any functional campaign.** The two A-24a rounds that
evaluated it are diagnostic only (§3).

## 3. Process deviation: the candidate ran before the gate was concluded

- **Criterion violated**: A-24a §9 "do not run an image that fails the gate"; the gate must precede any
  functional execution.
- **Cause**: the work followed the implementation order (build, level A, level B, then scan); the
  conventional scan was expected to be the gate, and the separate scan of compiled components was
  written later in the same session.
- **Executions, in order (UTC, 2026-12-14)** [M]:
  1. 21:11:31, build of the candidate (54 s). **The build executes extension code**: `INSTALL … FROM`
     a local repository and `LOAD` inside `pdr_step.duckdb_extensions install`, then `LOAD` again in
     the final `RUN … verify`. The fetch stage downloaded the three archives from
     `extensions.duckdb.org` over HTTPS; install and verify ran with `--network=none`.
  2. Development level A runs `a24adev1`, `a24adev2` (tooling defects), `a24adev3` (16/16).
  3. 21:19:17, level A run `a24aleva1`: 16/16 as expected, 11 s; `--network none`, `--read-only`,
     `--cap-drop ALL`, `no-new-privileges`.
  4. 21:19:33–21:26:56, campaign rounds `eqa24ar1` and `eqa24ar2` on per-run internal Docker networks
     (no NAT, no proxy, no egress): 20/20 cases equivalent in each, including B-CDC-CHECKPOINT.
  5. `supply_chain.py`: one `docker run --network none --entrypoint python` per image (baseline,
     candidate, reference) to hash the installed parser binary (no extension loaded by that command).
  6. 21:25:55–21:27:29, scan comparison (no image run): gate failure found.
  7. About 21:35, work stopped and reported.
- **Data**: synthetic only (seed 42, as-of 2026-09-28, 300 events; upstream v3.10.0 `659ffa0`).
- **Environment**: local Docker on the owner's workstation; no cloud call, no registry, no credentials.
- **Cleanup** [M]: every round removed its containers and networks (0 left); 14 containers before and
  after; a transient 15th was a `--rm` scanner container.
- **Results**: kept unchanged outside the repository (campaign work directory). They are **diagnostic
  evidence obtained in an execution not conformant with the gate**: not a functional or security
  approval of the candidate, not part of any acceptance evidence set.
- **Known impact**: the extension code ran in isolated containers without network on synthetic data;
  the same binaries are what upstream downloads at run time (A-23 reference side). No data left the
  machine. Other impact is not known.
- **Limits**: no runtime tracing; "no network" rests on the container configuration.
- **Later, minor (A-24a-R2 preflight)**: `reference_env.py verify` runs
  `docker run --network none` of the reference image `pdreq-reference:v3.10.0` for `pip freeze`. That
  image is not the blocked candidate and loads no extension, but R2 asked for static inspection only.
- **Corrective actions proposed**: the pre-execution gate of doc 44 §1; a build that never runs
  extension code before approval; scan of compiled components at lock level before any build; opt-in
  tests that load extensions on the host (`PDR_S01_PYTHON`) and the equivalence opt-ins stay off until
  the extensions are cleared.

## 4. Investigation of the findings (A-24a-R1; static inspection only)

Scanner: Grype v0.122.1 (digest-pinned), database v6.1.10 built 2026-12-14T06:33:18Z. Method:
CycloneDX SBOM of the compiled components, CPE match on versions read from the binaries. Primary
sources: OpenSSL vulnerabilities page (openssl-library.org) with its fix commits, curl
`docs/vuln.json`, CISA KEV catalog 2026.12.11. Inspection: `strings`, `nm` on the full `.symtab`,
`file`; no binary was executed for the investigation. All 18 are absent from KEV.

### 4.1 Composition [I]

DuckDB v1.5.6 (`069cc9f9`) `.github/config/extensions/*.cmake` pins httpfs `4bc690db`,
postgres_scanner `318dabb2`, ducklake `ac7595b0` (equal to the binary footers). Builds use
extension-ci-tools `v1.5-variegata`, whose default vcpkg commit `84bab45d` (2025-12-13) has not moved.

| Extension | Component | Version | Evidence |
|---|---|---|---|
| httpfs | OpenSSL | 3.6.0 | string "OpenSSL 3.6.0 1 Oct 2025", "built on: Sun Sep 27 18:27:42 2026 UTC"; vcpkg port 3.6.0#3 |
| httpfs | curl | 8.17.0 | vcpkg build path `url-8_17_0`; features `non-http` + `ssl` (no HTTP/2, GSS-API, GSASL, wolfSSL) |
| httpfs | zlib | 1.3.1 | "inflate 1.3.1" |
| httpfs | brotli, zstd | vcpkg port versions 1.2.0, 1.5.7 [E] | symbols, sources |
| postgres_scanner | OpenSSL | 3.6.0 | same string and build date |
| postgres_scanner | libpq | 18.3 per the official overlay manifest [I]; **not readable from the binary** | `duckdb-postgres@318dabb` `vcpkg_ports/libpq/vcpkg.json`; PostgreSQL 18 features in the binary (OAUTHBEARER, min/max protocol, scram_client_key) |
| postgres_scanner | lz4, zlib | libpq default features; vcpkg versions 1.10.0, 1.3.1 [E] | port manifest |
| ducklake | roaring | **pending** [P] | `vcpkg.json` dependency; no TLS or HTTP library found |

libpq is treated as **unidentified** by the scanner (no version read from the artifact) and is not
considered clean; its CPE (`postgresql:18.3`) matches 0 Critical and 64 High, mostly server-side
issues [H]; not analysed individually. roaring is unidentified.

### 4.2 The 18 Critical

"Critical" is the scanner severity, from CVSS 3.1 scores of ADP source `134c704f-…` (CISA-ADP [H] for
the identity) or NVD. The vendors rate them lower (column Vendor). Status: CONFIRMED = version in
the vendor's affected range and the affected code is linked (symbol present), exploitability in
DuckDB's use not demonstrated; N/A-DEMONSTRATED = affected code or platform demonstrably absent. No
false positive is claimed; this is not a VEX and does not change the gate.

| CVE | Component | Vendor | Fixed in | Condition | Static evidence | Status |
|---|---|---|---|---|---|---|
| CVE-2025-15467 | OpenSSL 3.6.0 | High | 3.6.1 | untrusted CMS/PKCS#7 with AEAD parameters | fix in `crypto/evp/evp_lib.c`; `evp_cipher_get_asn1_aead_params`, `EVP_CIPHER_asn1_to_param`, `PKCS7_dataDecode` present | CONFIRMED |
| CVE-2026-31789 | OpenSSL 3.6.0 | Low | 3.6.2 | 32-bit platforms only | ELF64 x86-64 | N/A-DEMONSTRATED (platform) |
| CVE-2026-34182 | OpenSSL 3.6.0 | Moderate | 3.6.3 | CMS AuthEnvelopedData | fix in `crypto/cms/cms_enc.c`; 0 CMS symbols | N/A-DEMONSTRATED (code absent) |
| CVE-2026-63073 | OpenSSL 3.6.0 | Low | 3.6.4 | CMP client response validation | fix in `crypto/cmp/cmp_vfy.c`; `ossl_cmp_msg_check_update` absent | N/A-DEMONSTRATED (code absent) |
| CVE-2026-75803 | OpenSSL 3.6.0 | Low | 3.6.4 | caller uses `EVP_Cipher()` on empty AEAD ciphertext | `EVP_Cipher`, OCB, ChaCha20-Poly1305 present | CONFIRMED |
| CVE-2026-8924 | curl 8.17.0 | Low | 8.20.1 | cookie engine | `Curl_cookie_add` | CONFIRMED |
| CVE-2026-19931 | curl 8.17.0 | Medium | 8.20.1 | Negotiate (GSS-API) | no `gss_*`, no negotiate code | N/A-DEMONSTRATED (code absent) |
| CVE-2026-86414 | curl 8.17.0 | Low | 8.20.2 | proxy CONNECT with origin credentials | proxy auth code | CONFIRMED |
| CVE-2026-11856 | curl 8.17.0 | Medium | 8.20.1 | Digest across origins | `Curl_input_digest` | CONFIRMED |
| CVE-2026-92388 | curl 8.17.0 | Low | 8.20.2 | FTP wildcard LIST | `Curl_wildcard_init`, `Curl_ftp_parselist` | CONFIRMED |
| CVE-2026-8925 | curl 8.17.0 | Medium | 8.20.1 | SASL through GSASL | no gsasl symbols | N/A-DEMONSTRATED (code absent) |
| CVE-2026-10536 | curl 8.17.0 | Low | 8.20.1 | HTTP/2 stream dependencies | no nghttp2, no `Curl_http2` | N/A-DEMONSTRATED (code absent) |
| CVE-2026-9079 | curl 8.17.0 | Medium | 8.20.1 | proxy credentials not cleared | proxy auth code | CONFIRMED |
| CVE-2026-87866 | curl 8.17.0 | Low | 8.20.2 | wolfSSL backend | only `lib/vtls/openssl.c` | N/A-DEMONSTRATED (code absent) |
| CVE-2026-18924 | curl 8.17.0 | Low | 8.20.1 | HTTP/2 server push | no nghttp2 | N/A-DEMONSTRATED (code absent) |
| CVE-2026-8927 | curl 8.17.0 | Medium | 8.20.1 | env proxy + Digest across proxies | Digest and proxy code | CONFIRMED |
| CVE-2026-8926 | curl 8.17.0 | Low | 8.20.1 | `.netrc` with user in URL | `Curl_parsenetrc` | CONFIRMED |
| CVE-2026-11564 | curl 8.17.0 | Low | 8.20.1 | native CA trust then custom CA on one handle | TLS code present; native-CA behaviour of the OpenSSL backend on Linux not established | applicability unknown |

Totals: 9 CONFIRMED, 1 applicability unknown, 8 N/A-DEMONSTRATED, 0 false positives. ("Fixed in" is
the first fixed release of the line in question; later lines have their own fixes.)

Limits: static only (symbols and strings, no disassembly, no execution); "present" means linked, not
reachable from DuckDB; N/A rests on the absence of the functions in the full symbol table and on the
vcpkg feature set. Absence of symbols, of reachability or of use is **not** an approval. A minimum fixed
version does not guarantee absence of future vulnerabilities; any alternative needs a complete new scan.

### 4.3 The 61 High

OpenSSL 30 (all with a fix; 18 no longer matched with OpenSSL 3.6.3, 12 still matched); curl 31 (all with
a fix; vendor ratings 29 Low, 1 Medium, 1 High; 10 no longer matched with curl 8.21.0, 21 still matched).
Not analysed individually [P].

### 4.4 Alternatives examined (no implementation)

| Alt | Result |
|---|---|
| Corrected official builds for 1.5.6 | none: extensions last modified 2026-09-27; the v1.5 CI line keeps vcpkg `84bab45` |
| DuckDB 2.0.1 (2026-11-20), official signed extensions [I] | OpenSSL 3.6.3, curl 8.21.0, zlib 1.3.2, libpq 18.4 (duckdb-postgres main manifest); same-database scan: **11 Critical** (2 OpenSSL, 9 curl): still fails; major version vs upstream pin `duckdb==1.5.6`; DuckLake catalog compatibility [P] |
| Official component updates | fixes exist upstream (OpenSSL 3.6.4, curl 8.23.0) but in no official signed extension build |
| Without httpfs | 1.5.6: the 13 curl Critical disappear, 5 OpenSSL Critical remain via postgres_scanner (2 CONFIRMED, 3 N/A); 2.0.1: 2 remain; the GCS S2 path loses its support |

No official option reached zero Critical on 2026-12-14 [M].

## 5. Complementary scan analysis (`tools/security/scan_compare.py`)

Reads only artifacts produced beforehand by the pinned scanners and an inventory of compiled components
(`pdr.embedded-components/1.0`); runs no Docker, scanner or binary; suppresses nothing; keeps the scanner
severity; does not touch `tools/images/gate.py`. Reports package vs CPE matches, compiled components,
unidentified components, new/removed findings, KEV, fix state, applicability `not assessed`, and
severity-source divergences. It lives outside `tools/images/` so that it is not an image input.

Re-analysis of the preserved A-24a artifacts [M, diagnostic]: images (same scanner and database):
baseline and candidate both 0 Critical, 89 High, 91 Medium, 19 Low, 55 Negligible; 0 new, 0 removed
(package catalogers do not see compiled components). Compiled components: 18 Critical, 61 High,
36 Medium, 7 Low, all CPE matches; per artifact httpfs 18/61, postgres_scanner 5/30, ducklake 0/0 with
its only component unidentified; 2 unidentified components (libpq, roaring); all 18 Critical show a
severity divergence with the vendor rating.

## 6. Tests in A-24a-R2

Only tests whose execution chain was checked to be independent of the blocked images and extensions:
the offline suite with every opt-in unset (no Docker container is created; verified with
`docker events`). Not run, by security block: `PDR_EQ_INTEGRATION`, `PDR_EQ_PIPELINE`,
`PDR_EQ_REFERENCE_PYTHON` (they run images whose DuckDB sessions load the v1.5.6 extensions) and
`PDR_S01_PYTHON` (`tools/s01/client.py` runs `LOAD httpfs; LOAD ducklake` on the host). Unit results
are not a functional validation.
