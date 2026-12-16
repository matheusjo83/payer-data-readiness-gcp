# 50. A-25 phase 1: static investigation of the HAPI FHIR Server and remediation strategy

Status: 2026-12-15. This document is static only. Nothing was run: no Java, Maven, container, build, pull,
scanner or HAPI. The trust boundary stays at alternative 1 (doc 48 §18): the gate is offline and real
approvals are disabled. The zero-Critical gate applies without exceptions. This document implements nothing
and proposes no waiver.

**Subject.** The standalone HAPI FHIR JPA Server image (`hapiproject/hapi`), used by upstream for
`fhir-server` and `fhir-server-provider`. The HAPI *libraries* embedded in the Synthea generator are a
separate subject (doc 49 §6). The two update strategies are not linked.

**Labels.**

| Label | Meaning |
|---|---|
| [M] | Measured in this step |
| [H-M] | Measured historically (2026-12-11/12), not re-run |
| [D] | Documentary: official source, read on 2026-12-15 |
| [E] | Estimate |
| [P] | Hypothesis |
| [B] | Blocked |

**Reused, not repeated:**
- doc 27 §2 (inventory);
- doc 32 §7 (A-10: v9.0.0-1, prototype);
- doc 33 §6 (rc1/rc2, Spring analysis, regression, probes, policy proposal);
- `docs/evidence/v0.4.0/hapi` and `docs/evidence/v0.3.0/images/hapi-investigation.json`.

## 1. Artifact inventory

| | A. Original (upstream pin) | B. Alternative (A-10) | C1. Prototype (A-10) | C2. rc1 | D. rc2 |
|---|---|---|---|---|---|
| Kind | original | official release, rejected | historical candidate | historical candidate, rejected | historical candidate, blocked |
| Reference | `hapiproject/hapi:v8.12.0-2` | `hapiproject/hapi:v9.0.0-1` | `pdrgcp/hapi-derived:proto` | `pdrgcp/hapi-derived:rc1` | `pdrgcp/hapi-derived:rc2` |
| Digest or ID [M] | `sha256:0ff86aac…ca04e` (Docker Hub digest) | `sha256:08afec00…e152f` (Docker Hub digest) | local ID `092f28be…` | local ID `5060151d…` | local ID `6fc3d846…` (no registry digest) |
| Starter revision [M] | `377e6eba` (2026-10-02) | `f92bae72` (2026-11-26) | from A | from A | from A |
| Platform [M] | linux/amd64 | linux/amd64 | linux/amd64 | linux/amd64 | linux/amd64 |
| Base [D] | `gcr.io/distroless/java21-debian13:nonroot` (by tag in the upstream Dockerfile) | same | A plus a multi-stage copy | A, `FROM scratch` with edited rootfs | same as rc1 |
| Java [M] | Temurin JRE 21.0.12.1 (`.deb`) | `JAVA_VERSION=21.0.13.1` (image config) | as A | as A | as A |
| Spring Boot / Framework | 3.5.14 / 6.2.19 [D][H-M] | 4.0.x / 7.0.10 [D][H-M] | as A | as A | as A |
| Server | Tomcat 10.1.59 in `main.war` | Tomcat 11.0.22 | 10.1.59 | 10.1.62 | 10.1.63 |
| HAPI / FHIR core | 8.12.0 / 6.9.12 [H-M] | 9.0.0 / 6.10.x [D] | as A | as A | as A |
| SBOM / scan | Syft 1.57.2 / Grype 0.122.1, DB 2026-12-11T06:24Z [H-M] | same tools; summary only, files not committed | summary only | committed | committed |
| Licence | Apache-2.0 (label) | Apache-2.0 | Apache-2.0 | Apache-2.0 | Apache-2.0 |
| Approval | none | none | none | none | **none**: blocked (doc 33 §6.6) |

- No artifact is approved because it was executed earlier.
- The rc2 changes are exactly three (doc 33 §6.1): libbrotli1, the removed OTel agent, Tomcat 10.1.63.

## 2. Historical Critical reconciliation [H-M]

Counts are per artifact. Each line is a different image, so the lines are **never summed**.

| Artifact | Occurrences | CVE/component pairs | Unique ids | Components | KEV |
|---|---|---|---|---|---|
| v8.12.0-2 | 11 | 11 | 11 | libbrotli1, opentelemetry-javaagent 2.24.0, spring-webmvc 6.2.19 (2), tomcat-embed-core 10.1.59 (6), tomcat-embed-websocket 10.1.59 (1) | CVE-2026-111497 (libbrotli1) |
| v9.0.0-1 | 19 | — | — | 18 in tomcat-embed-core/websocket 11.0.22, plus opentelemetry-javaagent 2.24.0 | none reported |
| proto | 10 | — | — | v8.12.0-2 minus libbrotli1 | removed |
| rc1 | 3 | 3 | 3 | spring-webmvc 6.2.19 (2), tomcat-embed-core 10.1.62 (CVE-2026-133325, new in rc1) | none |
| rc2 | **2** | 2 | 2 | spring-webmvc 6.2.19 | none |

- For v9.0.0-1 and proto only A-10 summaries exist (`hapi-investigation.json`); the scan files were not committed.
- Scanner ids:
  - the two Spring findings are reported as GHSA ids, each related to one CVE;
  - the other findings are reported as CVE ids.
- Severities:
  - the gate uses the scanner's severity, from GHSA and NVD;
  - the vendor ratings are recorded only next to it (§3). They are not used to downgrade a finding.
- The KEV removal is in `scan-diff.json`: `removed_in_rc2` contains CVE-2026-111497. The rc2 scan has no KEV.
- In the GitHub Advisory Database (GHSA) [D], tomcat-embed-core 11.0.22 has 5 Critical advisories, all fixed in
  11.0.25 or earlier. The scanner's 18 v9 findings also count NVD-only records. The two sources count
  differently, and neither is a current scan.

## 3. The two remaining Critical findings (spring-webmvc 6.2.19) [D]

| | CVE-2026-47884 | CVE-2026-47890 |
|---|---|---|
| Advisory | GHSA-pc63-qcmh-9cmg; spring.io/security/cve-2026-47884 | GHSA-j9f9-w8pj-32f8; spring.io/security/cve-2026-47890 |
| Published / last updated (GHSA) | 2026-08-27 / 2026-10-05 | 2026-08-27 / 2026-10-07 |
| Flaw | improper path limitation in `XsltView` (SSRF, RCE) | SSE stream corruption while rendering view fragments |
| Installed | spring-webmvc 6.2.19 inside `main.war` (A, rc1, rc2) | same |
| Affected (GHSA) | ≤ 5.2.25, 5.3.0–5.3.49, 6.0.0–6.0.30, 6.1.0–6.1.28, 6.2.0–6.2.19 (no patched OSS version); 7.0.0–7.0.8 → 7.0.9 | spring-webmvc and spring-webflux 6.2.0–6.2.19 (no patched OSS version); 7.0.0–7.0.8 → 7.0.9 |
| Severity (scanner, GHSA) | Critical, CVSS 9.8 | Critical, CVSS 9.8 |
| Severity (vendor) | MEDIUM (doc 33 §6.4, read 2026-12-12) | LOW (same) |
| Preconditions (vendor) | `XsltView` + a `"/**"` mapping rendering a view + an unspecified view name | streaming view fragments over SSE + attacker-controlled streamed data |
| KEV | no | no |
| EPSS | 0.0055 | 0.0048 |
| Fix status on 2026-12-15 | **no open-source 6.2.x fix**. Maven Central's last 6.2.x is 6.2.19; 6.2.20 is commercial support only. Spring Boot 3.5.16, the latest 3.5.x, still manages 6.2.19. Fixed only in 7.0.9 or later (Spring 7 / Boot 4) | same |

- **No change since doc 33.** No new OSS release and no GHSA update after early October.
- The spring.io pages returned no content to a static fetch. The vendor ratings are therefore the ones read
  on 2026-12-12.
- **What the earlier analysis shows, and what it does not.** Doc 33 §6.4–§6.5.1 found:
  - no reference to the affected classes in the bytecode [H-M];
  - no SSE or XSLT response in 12 runtime probes [H-M].

  That is absence of evidence of the vulnerable path. It is not absence of the affected code, which is
  present, and not absence of the vulnerability. The finding stays Critical and blocking. No waiver is
  proposed.

## 4. Inventory coverage: what the historical SBOM did not see

The FreeMarker lesson from doc 49 §3, applied to HAPI. Two coverage tools ran over this step's inputs:
- `tools/images/archive_inventory.py`: a new static tool, run on the `main.war` of the pinned v8.12.0-2 image.
  It reads ZIP metadata only. The WAR was copied out of a `docker image save` stream of the existing local
  image; no container started and no class was loaded. WAR SHA-256 `a256639a…f678`, 388,197,072 bytes [M].
- The GitHub Advisory Database, queried for every coordinate in the rc2 SBOM [D].

### 4.1 Java runtime: a scanner blind spot that can hide Critical-rated issues

- The JRE is the Temurin package `temurin-21-jre=21.0.12.1.0+1-0`, a `.deb` in a Debian base [H-M SBOM].
- Grype checked the `.deb` packages against Debian's feed, which has no record for this package. The
  2026-12-11 scan therefore reported **0** Java runtime findings [H-M]: in rc2, 118 dpkg and 26 Java matches,
  none for Temurin.
- OpenJDK advisories [D]:

| Advisory | Affected Java 21 up to | CVEs | Highest CVSS (vendor) |
|---|---|---|---|
| 2026-10-20 | 21.0.12.1 | 56 | 7.5 |
| 2026-10-21 | 21.0.13 | 1 | **9.1** (CVE-2026-91403, security-libs) |
| 2026-10-24 | 21.0.13.0.2 | 1 | **9.1** (CVE-2026-114820, security-libs) |
| 2026-11-17 | 21.0.13.0.3 | 13 | 8.1 |

- **21.0.12.1 (A, rc1, rc2) is within all four ranges** [D]. That includes two issues the vendor rates
  9.1, which is Critical on the CVSS v3 scale. They were published before the scan's DB was built, so this is
  a coverage gap, not a stale database.
  - These are documentary vendor ratings, not scanner results.
  - The gate's scanner severity for them is **unknown**.
  - They must be treated as potentially blocking.
- **v9.0.0-1 has 21.0.13.1.** Temurin 21.0.13.1+2 was released on 2026-11-18. Whether it contains the 2026-10-24
  and 2026-11-17 fixes is not documented in what was read [P].
- **Consequence.** The known Critical set of every HAPI artifact is larger than its scan count. For rc2: 2
  scanner Criticals [H-M], plus 2 Java issues rated 9.1 by the vendor [D].

### 4.2 Inside the WAR [M]

- **Counts:**
  - 375 nested archives, in `WEB-INF/lib` and `WEB-INF/lib-provided`;
  - 192 application classes;
  - WAR-level Maven metadata for the starter and the test-page overlay.
- **SBOM match by identity:** 372 of 375 jars. The 3 not matched are web assets (WebJars) missing from the SBOM:
  - jquery 3.5.1;
  - moment 2.29.4, with 1 Medium GHSA advisory (fixed in 2.31.0) [D];
  - awesome-bootstrap-checkbox 1.0.2.
- **No Maven metadata:** 115 jars, for example `spring-webmvc`, `tomcat-embed-core`, `hibernate-core`,
  `postgresql` and `h2`. Syft named them from file name and manifest. **48 SBOM coordinates have a guessed
  group id** (group = artifact, for example `json-path:json-path`), so a query by coordinate can miss
  advisories.
  - Re-queried with corrected ids: 0 Critical [D].
  - libthrift 0.24.0 shows the opposite gap: Grype matched 6 CVEs through NVD/CPE that GHSA does not list.
- **Shaded or relocated code with unknown versions:**
  - `xml-patch-0.3.1` repackages commons-io and jopt-simple, versions not recorded;
  - `third-party-jackson-core-2.26.4` is the AWS SDK's copy of jackson-core, version not recorded;
  - `woodstox-core` shades MSV/isorelax;
  - `prometheus-metrics-exposition-formats` shades protobuf 4.33.0, version visible in the package name;
  - `nimbus-jose-jwt` shades gson 2.12.1;
  - `graphql-java` shades guava 32.1.2 and antlr 4.11.1.
- **Several components in one jar:** 6 jars, for example icu4j (8 modules), angus/jakarta.mail and nimbus.
- **Native code:**
  - `sqlite-jdbc-3.53.2.0` carries the SQLite C library for 20 platforms. Its version is inferred from the
    jar version [P].
  - `ojdbc11` carries `libtfojdbc1.so`.
  - The JRE carries its own native libraries (`libfreetype`, `liblcms`, `libjavajpeg`, and others), covered
    only by Java updates.
- **Nested data:** `h2` contains `org/h2/util/data.zip`. The test-page overlay WAR in `lib-provided` was opened:
  it holds 24 classes, 2 scripts and no jars.
- **Operating system:** 25 Debian packages, matched by the dpkg matcher [H-M].

### 4.3 Still unidentified

- The versions of the relocated commons-io, jopt-simple and jackson-core copies.
- The SQLite C library version (inferred only).
- The JRE's bundled native libraries.
- The real coordinates of the 48 guessed group ids, mapped only for 17 security-relevant ones.
- v9.0.0-1 as a whole: no SBOM was committed and its WAR was not read in this step.

**The inventory is not complete.**

## 5. Official sources read (read-only, 2026-12-15)

- GitHub API:
  - `hapifhir/hapi-fhir-jpaserver-starter`: releases, tags, commits since 2026-11-20, `pom.xml` and
    `Dockerfile` at v8.12.0-2, v9.0.0-1 and master;
  - `hapifhir/hapi-fhir` at tag v9.0.0 (`28e4e97c`): upgrade notes and 79 changelog entries;
  - `adoptium/temurin21-binaries`: releases.
- Docker Hub tag list for `hapiproject/hapi`.
- Maven Central: metadata for `spring-webmvc`, `spring-boot`, `tomcat-embed-core` and `hapi-fhir-base`;
  `spring-boot-dependencies` 3.5.14, 3.5.16 and 4.0.10; `hapi-fhir` 8.12.0 and 9.0.1.
- GitHub Advisory Database: 407 Maven coordinates (the rc2 SBOM plus 9 alternative lines), plus 25 corrected or
  npm coordinates. No GHSA advisory for these coordinates was published after the scan DB was built.
- OpenJDK vulnerability advisories (2026-10-20, 10-21, 10-24, 11-17); Adoptium API.

Hashes of every input are in `docs/evidence/a25-hapi-static/provenance.json`.

## 6. Alternatives

| | Version, origin | Critical status [label] | Compatibility | Verdict |
|---|---|---|---|---|
| **A. Current official release** | `v9.0.0-1` (2026-11-26, starter `f92bae72`, HAPI 9.0.0). Master is identical. No newer image | 19 historical [H-M]; Tomcat 11.0.22 still has 5 GHSA Critical advisories [D]; OTel agent 2.24.0 Critical [D]; Java mapping [P] | major line: HAPI 9, Boot 4, Spring 7, Hibernate 7, Jackson 3 [D] | not acceptable as published |
| **B. Release closest to upstream** | `v8.12.0-2` (pinned), `v8.12.0-1`, `v8.10.0-x` | Spring 6.2.x ≤ 6.2.19 in all of them; no OSS fix exists [D] | same line as upstream | **[B]** for Spring |
| **C. Minimal update of rc2** | replace spring-webmvc 6.2.19 | no OSS 6.2.x fix [D]. Putting Spring 7 jars under Boot 3.5 is binary-incompatible [P, high]; HAPI 9 notes say the lines are not binary-compatible [D] | — | **[B]** |
| **D. Reproducible rebuild of official source** | D1: starter v8.12.0-2 source | still Spring 6.2.19 | — | **[B]** |
| | D2: starter `image/v9.0.0-1` source (`f92bae72`), with Tomcat ≥ 11.0.25 through the `tomcat_embed_version` property (11.0.30 latest on Central [D]), no OTel agent, base pinned by digest with a JRE that has the October and November OpenJDK fixes | known advisories cleared on paper [D]; a scan is still owed | v9 line (see F) | candidate, needs F |
| **E. Derived image, minimal changes** | v9.0.0-1 digest, rc2-style edits: Tomcat 11.0.22 → 11.0.30 jars in the WAR, OTel agent removed, JRE replaced if needed | known advisories cleared on paper [D] | v9 line (see F) | fallback, weaker provenance (patched WAR) |
| **F. Major migration** | HAPI 9 line, implied by D2, E and A | — | breaking platform change [D] | needs a **separate owner decision and an ADR** |

**Per-alternative details [D]:**
- **Licence:** all Apache-2.0.
- **Java:** 17 to build, 21 to run.
- **PostgreSQL:**
  - the v8 line uses `HapiFhirPostgresDialect` on PostgreSQL 16 (doc 27);
  - the HAPI 9 notes say "the generated database schema is unchanged … no database migration is required";
  - HAPI 9 drops MySQL only.
- **FHIR R4:** unchanged.
- **Maintenance [E]:** the v8 line is frozen on a Spring line that is out of OSS support; the v9 line follows
  upstream HAPI.
- **Portability:** identical on AWS, GCP and Azure; nothing is cloud-specific (the EEF premise).

**Effort [E]:**
- D2: about 1–2 agent days for build, SBOM, scans and the SG0–SG5 records, plus a regression campaign of about
  4–6 h on this machine.
- E: less build effort, plus the same regression.

## 7. Static compatibility of the v9 line (F) [D/P]

Relevant HAPI 9.0.0 changes, from the official changelog:

| Area | Change | Risk to upstream |
|---|---|---|
| Platform | Boot 4, Spring 7, Hibernate 7.2, Hibernate Search 8.2, Jakarta Servlet 6.1 / Persistence 3.2; launcher class moved (`org.springframework.boot.loader.launch.PropertiesLauncher` in the v9 entrypoint [M]) | startup and configuration keys [P, medium] |
| JSON | Jackson 3 (`tools.jackson`) with changed defaults | serialization details (number and date formatting) [P, medium] |
| Persistence | schema unchanged; dialects pin column types | fresh database per campaign [P, low] |
| Transactions | an unchanged resource resubmitted with an auto-versioned reference is now a no-op | `fhir-publish` idempotence and `meta.versionId` counts [P, **high**: semantic] |
| Conditional create | bare-query `ifNoneExist` now pre-fetched in batches | same result expected; performance and order [P, low] |
| Conditional update | the client id in the body is honoured under the ALPHANUMERIC/ANY id strategy | ids of published resources [P, medium] |
| Terminology | codes from an unknown CodeSystem are no longer valid in `$expand`, `$validate-code` and `:in` | `fhir-validate`, prior-auth questionnaires [P, medium] |
| Security | PATCH and conditional-create responses no longer leak content to write-only clients | the gateways are the access boundary; positive [D] |
| Bulk export | a new converter hook; NDJSON stays the default | `$export` / `$davinci-data-export` through the gateway [P, low] |

**Areas without a documented change** (still need regression):
- CapabilityStatement;
- search and paging (`_count`, `_since`, `_typeFilter`, `_elements`, `_summary`, the one-minute search
  cache);
- references;
- `$everything`;
- compression;
- health and readiness;
- timeouts;
- connection pool;
- failure behaviour, including the provider restart race of doc 33 §6.5.

**Two independent servers:** `fhir-server` (patient) and `fhir-server-provider`. Both take the same image, on
separate databases (`hapi_patient`, `hapi_provider`).

**Flows** (upstream checks, X12 scope unchanged, no new interoperability requirement):

| Flow | Through | Most exposed to |
|---|---|---|
| CARIN BB / Patient Access | patient gateway → `fhir-server` | publish idempotence, versionId, search |
| PDex, Provider Access, Payer-to-Payer | provider gateway → `fhir-server-provider` (`$davinci-data-export`, `$bulk-member-match`, `$member-match` in the gateway; HAPI `$export` underneath) | bulk export jobs, Binary cleanup, restart race |
| CRD, DTR, PAS | prior-auth service and gateway (`$submit`, `$inquire`, `$questionnaire-package`) | terminology change |
| SMART | the upstream auth server; HAPI only behind the gateways | none expected |
| Publication | `fhir-publish`, `reference-audit` | transaction semantics |
| SQL on FHIR | DuckDB views over the published data | indirect: serialization |

## 8. Historical regressions reused [H-M]

All of these ran on 2026-12-11/12, locally, with upstream v3.10.0 `659ffa0`, the same seeds and the same
generator defaults (doc 33 §6.5). Each result belongs **only** to the artifact named here.

| Evidence | Artifact | Cases | Result | Limits |
|---|---|---|---|---|
| `regression/run1` (doc 33 §6.5) | A vs rc2 | full battery: patient API 143, provider 175, security 112, prior auth 107, failures 12, validation, publish, audits | A 560/560; rc2 559/560 (provider "export jobs: restart": a Binary copy left after 60 s, a known upstream race) | one sample per image |
| `regression/repeat` | A vs rc2 | provider check, 3 iterations per preparation | 1st iteration 175/175 on both; iterations 2–3 fail the same 11 checks on both | the upstream check is not re-runnable on the same state |
| `regression/fresh`, `fresh2` | A vs rc2 | 28 fresh samples of the provider check | 175/175 each; restart check A 16/16, rc2 15/16 | low-rate difference not excluded |
| `probe/spring-probe-rc2.json` | rc2 | 12 Spring probes | no SSE or XSLT response | absence of the path for the requests tried |
| A-10 smoke | proto | `/metadata`, gzip, create | 200, gzip, 201 | smoke only |

None of these applies to a v9-line candidate.

## 9. Phase-2 regression matrix (reuse first)

| Area | Reused harness | New |
|---|---|---|
| Publication, audits | `tools/bench/hapi_regression.py` (upstream make targets unchanged) | versionId and history counts after a second publish |
| Patient/provider API, prior auth, security, failure, validation | same | terminology results compared per code |
| Provider restart race | fresh-sample method (doc 33 §6.5) | at least as many samples as rc2 had |
| Spring/Tomcat negative probes | `tools/images/spring_probe.py` | Tomcat 11 equivalents if needed |
| Serialization | — | canonical-JSON diff of every read; business fields never normalized |
| Bulk export | provider check | NDJSON byte and record multiset comparison |

The comparison runs side by side: original v8.12.0-2 against the candidate, on the same stack. Every result is
classified as approved, divergent, inconclusive or blocked. Starting up, compiling or returning HTTP 200 is
not evidence of equivalence.

## 10. Recommended strategy for phase 2 (not implemented)

1. **First choice, a fixed official release.** None exists today [D]. Watch for a starter image built on
   Tomcat ≥ 11.0.25 without the vulnerable agent. Recheck at every HAPI release and on the doc 33 review date
   (2026-12-31).
2. **Second, a minimal update of rc2** (patch the v8 line). **Blocked [B]**: Spring 6.2 has no open-source fix.
   C and D1 are rejected.
3. **What remains needs F**, the HAPI 9 major migration. It is **an owner decision through an ADR**, and a
   deviation from the upstream pin (`v8.12.0-2`).
4. If F is approved, choose **D2** first: a reproducible rebuild of the official starter source at
   `f92bae72`, with:
   - Tomcat raised through the existing property;
   - no OTel agent;
   - base images pinned by digest;
   - a JRE with the OpenJDK fixes.

   No fork and no source change. Stop and ask if a source change is needed. **E** is the fallback if D2 cannot
   be built reproducibly.
5. **Java runtime, every route.** The JRE must be checked against the OpenJDK advisories by version
   (§4.1) as well as by the scanner, which misses it.
6. If none of this clears every Critical, HAPI stays **blocked**. No waiver.

## 11. Supply-chain plan (future; not executed)

| Stage | Requirement |
|---|---|
| Source | starter tag `image/v9.0.0-1` at `f92bae72` (or a later official tag); HAPI parent from Maven Central by version and checksum |
| Build | builder images by digest (the upstream Dockerfile uses tags); Maven with `-ntp`; a dependency list resolved once and recorded with SHA-256 (no Maven lockfile exists upstream); plugins pinned; Central only, no snapshot repositories; no `curl` of the OTel agent; JDK 17 to build, recorded |
| Image | `gcr.io/distroless/java21-debian13` by digest; JRE version recorded and checked against the OpenJDK advisories; platform `linux/amd64` |
| Provenance | source commit, builder digests, dependency hashes, image digest, build record (SG2); reproducibility: two builds, same WAR hash (or an explained difference), same image content |
| Inventory | Syft SBOM **plus** `archive_inventory.py` over the WAR (jars without Maven metadata, shaded code, native libraries, web assets) **plus** the JRE version against OpenJDK advisories; licences |
| Scan | Grype with a DB younger than 24 h; GHSA by coordinate with corrected group ids; zero Critical, zero KEV; new Highs triaged |
| Gate | SG0–SG5 records; SG5 (execution) needs real approvals, therefore SIGN.3 and A24A-SIGN.R; human review |

Build, scan and execution are separate. A clean scan allows nothing to run. Reproducibility of the build is
not functional equivalence (§9).

## 12. Phase-2 acceptance criteria

- **Identity:** image digest; source commit; WAR hash.
- **Provenance:** the build records of §11, and two builds that agree.
- **Inventory:** every relevant component identified, including the JRE, shaded code and web assets. Any
  unknown left is a named, justified exception to the inventory, not a pass.
- **Vulnerabilities:**
  - zero Critical and zero KEV, from Grype with a DB younger than 24 h **and** the OpenJDK advisory check;
  - new Highs triaged.
- **Gate:** SG0–SG5 records complete.
- **Functional:** the §9 matrix with no divergent result. Each inconclusive result is explained and accepted
  by the owner.
- **PostgreSQL:** fresh-schema start and the publish → restart → audit cycle.
- **Failure behaviour:** the 12 upstream failure checks, and the restart race at no worse rate.
- **Interoperability:** every flow in §7 preserved.
- **Deviation from upstream:** recorded, with an ADR.

## 13. Decision matrix

| Criterion | A v9.0.0-1 as published | B / C / D1 (v8 line) | D2 rebuild v9 | E derived v9 |
|---|---|---|---|---|
| Security | fails: 19 [H-M] / ≥ 6 Critical advisories [D] | fails: 2 Spring, no fix [D][B] | known advisories cleared on paper [D]; scan owed | same as D2 |
| Compatibility | major [D] | same line as upstream | major [D]; semantic risks [P] | same as D2 |
| Deviation from upstream | version only | none or minimal | version, Tomcat property, no agent | version, patched WAR |
| Reproducibility | n/a (vendor build) | n/a | to be shown [P] | the WAR patch is reproducible (rc2 precedent) [H-M] |
| Provenance | vendor digest, no signature checked | vendor | strongest (own build from tag) [E] | mixed: vendor plus patch |
| Effort [E] | low | — | 1–2 days plus regression | about 1 day plus regression |
| Maintenance [E] | follows upstream | dead end (Spring 6.2 OSS ended) | follows upstream | each release re-patched |
| Portability | full | full | full | full |
| Residual risk | high | high | medium [P] (semantic) | medium [P] |
| Needs SIGN.3 to run | yes | yes | yes | yes |
| Needs A24A-SIGN.R | yes, before any real approval | yes | yes | yes |

## 13a. Static tools added in this step

| Tool | What it does | Tests |
|---|---|---|
| `tools/images/archive_inventory.py` | standard library only; reads ZIP metadata and small text entries; no class loading, no extraction to disk; limits on entries, nested size, count, depth and total bytes | 9 tests, synthetic fixtures |
| `tools/images/hapi_static_evidence.py` | builds the evidence; publishes through `safe_publish` | 5 tests |

- Neither tool is on any product execution path.
- Version strings with four dot-separated numbers are stored as structured parts, and Maven coordinates as
  separate fields. So the sanitizer, unchanged, makes 0 replacements and nothing is omitted.

## 14. Evidence

`docs/evidence/a25-hapi-static/` holds 9 files, published through `safe_publish` with `MANIFEST.json` and
`provenance.json`:

| File | Content |
|---|---|
| `historical-criticals.json` | per-artifact Critical reconciliation |
| `spring-remaining.json` | the two remaining Spring findings |
| `runtime-java.json` | JRE identity, scanner coverage, OpenJDK advisories |
| `war-inventory.json` | the nested jars with hashes, coverage classes, SBOM coverage |
| `alternatives.json` | tags, releases, BOM versions, HAPI 9 notes, 432 advisory queries |
| `local-images.json` | inspect metadata of the local HAPI images |

Earlier evidence is unchanged.

## 15. Blockers and hypotheses

- **[B]** Spring 6.2 has no open-source fix, so the v8 line cannot reach zero Critical.
- **[B]** Running any candidate needs SG5, therefore SIGN.3 and A24A-SIGN.R. Alternative 1 is in force.
- **[B]** F (HAPI 9) needs an owner decision and an ADR.
- **[P]** The Java runtime may hold Critical-rated issues the scanner cannot see (§4.1). The Temurin
  21.0.13.1 mapping is unknown.
- **[P]** The HAPI 9 semantic changes (§7) may alter publish idempotence and versionId counts.
- **[P]** The relocated and unknown components (§4.3) may carry advisories.
- **Cross-reference, not investigated.** The generator image's Java (openjdk-21 21.0.13.1, a Debian package)
  belongs to A-24b. Whether the October and November advisories cover it is open.

## 16. Addendum: A-25 phase 1.1 review and corrections (recorded in A-26 phase 1)

The evidence in `docs/evidence/a25-hapi-static/` is **not** republished. These notes correct or complete the
text above.

- **Merge:** PR #19 was authorized at head `d41df4a2c199b92bf4e0e798d133a412f9b773f0` and merged as
  `80ab9f4317f363ecf5429d060d06902ac53ec6c1` (tree equal to the head, linear history). The post-merge `main`
  CI run 49676581649 was green.
- **Tests:**
  - local run: 1115 collected, 1106 passed, 8 skipped, 1 expected failure;
  - CI: 1115 collected, 1104 passed, 10 skipped, 1 expected failure.
- **Correction (§4.3):** of the 48 guessed SBOM group ids, 11 were re-queried with another group, so **37
  were not re-queried**. The A-25 report said 31.
- **Correction (§14):** the 432 advisory queries cover **426 unique coordinates**. 6 corrected queries
  repeated a coordinate already queried.
- **Raw inputs:** the 110 raw input files are preserved outside the repository and match the provenance
  (110/110).
- **JRE:** any candidate JRE needs evidence that the OpenJDK patches are incorporated in the exact build. A
  version number is not enough. The generator JRE (openjdk-21 21.0.13.1) is still to be assessed, in the
  Synthea compatibility study.
- **OpenTelemetry:** before the agent is removed or updated, its role in metrics, logs and traces must be
  established. The impact on EEF and on AWS/GCP/Azure comparability must be assessed, and an update to a
  fixed agent weighed against removal (ADR 0017).
- **Representation:** structured versions and coordinates (`structured()`, `coord()`) are the standard for
  evidence. A-26 reuses them.
- **`check_repo`:** test strings that look like e-mail addresses are built from parts. The check itself is
  unchanged.
- **`archive_inventory.py`:** duplicate entry names were not handled explicitly (`getinfo` returns the last
  one). A-26 phase 1 added a fail-closed identity check (doc 51 §2). The provenance hash of this evidence
  is declared, change by change, in the cumulative registry `docs/evidence/source-transitions.json`
  (A-26 phase 1.2; doc 51 §2.3).
- **ADR:** the HAPI 9 line is recorded as a remediation candidate only, in ADR 0017.
