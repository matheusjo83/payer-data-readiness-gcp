# 49. A-24b phase 1: static investigation and remediation strategy for the Synthea generator

Status: **static investigation only (2026-12-15).** The owner chose trust-boundary alternative 1 for now
(doc 48 §2.4): the Security Gate stays offline and real approvals stay disabled. Nothing was run:
- no generator, Java class, JAR, Gradle, Maven or build script;
- no container, build or pull;
- no new scan.

Every figure carries one of these labels:

| Label | Meaning |
|---|---|
| **[M]** | measured now: bytes read from the official asset |
| **[H-M]** | measured historically: the 2026-12-11 scan, not re-run |
| **[D]** | documentary: official metadata or advisory database at the query time (2026-12-15) |
| **[E]** | estimate |
| **[P]** | hypothesis |
| **[B]** | blocked |

Evidence: `docs/evidence/a24b-generator-static/` (§11). Cloud cost: USD 0.00.

## 1. Generator identity

| Item | Value | Label |
|---|---|---|
| Synthea | v4.0.0, `synthea-with-dependencies.jar`, release published 2026-03-05T22:37:08Z | D |
| Origin | `https://github.com/synthetichealth/synthea/releases/download/v4.0.0/synthea-with-dependencies.jar` | D |
| Hash | SHA-256 `ed43c20a…e6ecc1`: equal in upstream v3.10.0 `generate_synthea.sh`, our Dockerfile and the GitHub asset digest; size 201 164 144 bytes | D (the whole jar was not downloaded, so the hash was not recomputed locally) |
| Tag | `v4.0.0` → `0185c09ea9d10a822c6f5f3ef9bdcbcbe960c813` (target branch `jdk25`) | D |
| Jar build | `MANIFEST.MF`: Build-Version `v3.4.0-18-ga07a65555`, Gradle 9.2.1, Build-Jdk 17.0.18, built 2026-03-05T14:41 | M |
| Provenance gap | Jar built from `a07a6555`, one commit **before** the tag. The tag commit only changes `mavenVersion` in `build.gradle`: same source, but the jar is not a build of the tag. No signature or attestation is published. | M + D |
| Image of origin | `pdrgcp/generator:0.3.0-local`, image ID `ec612c6d83f1` (local; listed, not inspected or run) | M (listing) |
| Java | openjdk-21-jre-headless 21.0.13.1 in the image. Classes in the jar: majors 51/52/55/61, so Java 7–17; multi-release versions 9/11/21 | H-M / M |
| Content | 73 461 entries, 60 048 classes, 110 `pom.properties`; nested data archives `export/cms_uat_*.zip` (not inspected) | M |
| SBOM | Syft 1.57.2, 2026-12-11T21:43:03Z; 111 Maven components in the jar (110 plus the jar itself) | H-M |
| Scanner | Grype 0.122.1, DB v6.1.10 built 2026-12-11T06:24:32Z | H-M |
| Licence | Apache-2.0 (repository). Embedded licences per component are mostly `NOASSERTION` in the SBOM | D / H-M |

## 2. The 17 historical Critical findings, reconciled

All counts are **[H-M]**. None is a current count: no new scan exists.

| Measure | Value |
|---|---|
| Occurrences (Grype matches) | 17 |
| CVE/component pairs | 17 |
| Unique advisories, which equal unique CVEs | 5 |
| Components | 10 |
| KEV | 0 |

| Advisory | CVE | Components | Fixed in | EPSS |
|---|---|---|---|---|
| GHSA-599f-7c49-w659 | CVE-2022-42889 (Text4Shell class) | commons-text 1.9 (**direct** dependency) | 1.10.0 | 0.99931 |
| GHSA-jqh6-9574-5x22 | CVE-2023-24057 | FHIR core 5.6.36: convertors, r4b, r5, utilities, validation (5) | 5.6.92 | 0.01223 |
| GHSA-p7m9-v2cm-2h7m | CVE-2026-33180 | FHIR core 5.6.36: convertors, dstu2, dstu2016may, dstu3, r4, r4b, r5, utilities, validation (9) | 6.9.0 | 0.0031 |
| GHSA-vr79-8m62-wh98 | CVE-2026-34361 | FHIR core validation 5.6.36 | 6.9.4 | 0.00343 |
| GHSA-2f55-g35j-5jmf | CVE-2026-55471 | FHIR core utilities 5.6.36 | 6.9.10 | 0.00376 |

- The FHIR core modules are **transitive**, through `hapi-fhir-* 6.1.0`.
- Severity is the scanner's, from the GitHub advisory namespace. No separate vendor severity is published.
- The GitHub Advisory Database reproduces the same 17 pairs at the query time **[D]**.
- At the same scan **[H-M]**, the jar components also had 70 High, 18 Medium and 1 Low. They are outside the gate's Critical rule, but relevant to any future policy.

## 3. Correction found statically: a Critical invisible to the historical scan

- **FreeMarker 2.3.31** is embedded in the jar. Its version is confirmed by the jar's own `freemarker/version.properties` **[M]** (build 2021-02-09).
- It has a Critical advisory: **GHSA-27j2-h3m2-8237 / CVE-2026-84939** (template-loading path traversal, CVSS 9.1), affecting 2.2.0–2.3.34, fixed in **2.3.35** **[D]**.
- It is used by Synthea's `CCDAExporter` and `ClinicalNoteExporter` **[D]**, by code search.
- Why it was missed: FreeMarker has no `pom.properties` in the fat jar, so Syft did not identify it and Grype never matched it.
- The known Critical set is therefore **at least 18 pairs, 6 advisories and 11 components** **[D]**, pending a new scan with an embedded-component inventory.

## 4. Dependencies identified and not identified

- **Identified [M]:** 110 coordinates, from `pom.properties`. The list is in the evidence (`jar-inventory.json`).
- **Declared in `build.gradle` but without `pom.properties` in the jar [M + D]**, which makes them scanner blind spots:
  - `com.jayway.jsonpath:json-path:2.7.0`: one Medium advisory **[D]**;
  - `org.freemarker:freemarker:2.3.31`: Critical, §3;
  - `org.graalvm.js:js` and `js-scriptengine`, `org.graalvm.sdk:graal-sdk` 25.0.1, with Truffle, polyglot, regex, shadowed `icu4j` and `xz`: modules present **[M]**, version from `build.gradle` **[D]**, no advisory found **[D]**;
  - `info.cqframework` cql, model, cql-to-elm, model-jackson and elm-jackson 2.1.0: no advisory found **[D]**;
  - `com.squareup.okhttp3:okhttp:4.10.0` and its transitive Kotlin stdlib and okio: versions **[P]** 1.6.20 and 3.0.0; okio has one Medium **[D]**.
- **Unidentified, or identity uncertain:**
  - `lib/sbscl/SimulationCoreLibrary_v1.5_slim.jar`: a local file dependency with no Maven identity;
  - the GraalVM shadowed libraries' versions;
  - transitive dependencies of CQL, OkHttp and GraalVM;
  - the two `export/cms_uat_*.zip` data archives.
- "No advisory found" is **not** "no Critical": the GitHub database is one source, and Oracle publishes GraalVM fixes in its own advisories.

## 5. Official sources consulted (read-only)

- GitHub REST API for `synthetichealth/synthea`: releases, tags, commits, compare, contents of `build.gradle` and `gradle-wrapper.properties`.
- The official release asset, read by HTTP Range: central directory, `MANIFEST.MF`, `pom.properties`, version files, class headers. The asset was **never downloaded whole and never executed**.
- GitHub Advisory Database REST `/advisories`, per Maven coordinate.
- Maven Central: `ca/uhn/hapi/fhir` metadata, and the parent POMs of HAPI FHIR 8.8.3, 8.10.3, 8.12.1 and 9.0.1.
- The upstream v3.10.0 export in the project cache (`generate_synthea.sh`, `synthea.properties`): read-only.
- Reading the owner's separate local upstream checkout was refused by the session's permission controls and was not retried.

## 6. Alternatives

| | A. Latest official release | B. Release compatible with upstream | C. Rebuild of official v4.0.0 source, pinned dependencies | D. Selective dependency substitution | E. Pre-generated dataset |
|---|---|---|---|---|---|
| Version / tag | none newer than v4.0.0. `master-branch-latest` (`0857400e`, 2026-11-25) is a rolling build, `4.0.1-SNAPSHOT` | v4.0.0 (`0185c09e`), the one upstream pins | v4.0.0 tag `0185c09e` | inside the existing jar or the C build | the 2026-12-11 output (24 files, 609 078 records) |
| Dependencies | **identical** to v4.0.0: commons-text 1.9, HAPI 6.1.0 (core 5.6.36), FreeMarker 2.3.31 [D] | same as today | overrides: commons-text 1.10.0 [D]; FreeMarker 2.3.35 [D]; FHIR core ≥ 6.9.10, which needs HAPI ≥ 8.10.3 (core 6.9.12) [D] | same targets | n/a |
| Removes the known Criticals | **no** [D] | **no** | yes, for the 6 known advisories, if the overrides hold. Advisory database: none on commons-text 1.10.0, FreeMarker 2.3.35 or core 6.9.12 [D]. Not a scan result [P] | patch lines only (commons-text, FreeMarker) [P]; FHIR core needs C | removes the generator from the path, not the Criticals |
| Java | 17 source; release built on JDK 17 | same | 17 (HAPI 8.x needs 17) [D] | same | n/a |
| API change | none expected | none | HAPI 6.1 → 8.x: **major**, with probable source changes in Synthea's FHIR exporters [P] | jar surgery: unsupported | none |
| Data / semantic risk | n/a | n/a | **high** for the FHIR serializer and model jump [P]; low for commons-text and FreeMarker [P] | high (untested combination) | none, but static |
| Determinism risk | n/a | n/a | medium [P]: same seeds; serializer changes alter bytes, not necessarily records | unknown | none |
| Effort | — | — | medium to high [E]: reproducible Gradle build, verification metadata, possible exporter patch | low build effort, high validation risk | low |
| Limits | blocked [B] | blocked [B] | a different jar than upstream (GCP-side deviation); needs build authorization and later execution (SG2–SG5) | patching a fat jar is not a reproducible supply chain | partial validation only; no regeneration; data identity rests on recorded hashes; not verified to exist on disk [P] |

Dependency reductions considered and rejected as a complete answer:
- Excluding unused FHIR modules (convertors, validation, r4b, r5, dstu2016may) shrinks the surface. But `r4`, `dstu2`, `dstu3` and `utilities` stay, together with CVE-2026-33180 and CVE-2026-55471.

## 7. Recommended strategy for phase 2 (not implemented)

1. **No official fixed release exists** (A and B blocked). Watch upstream Synthea for a release that moves to HAPI ≥ 8.10.3, commons-text ≥ 1.10.0 and FreeMarker ≥ 2.3.35; that would replace everything below.
2. **Recommended: C, a reproducible rebuild of the official v4.0.0 tag**, with the smallest dependency change:
   - Overrides:
     - commons-text 1.10.0 or later;
     - FreeMarker 2.3.35 or later;
     - HAPI FHIR 8.10.3 or later (FHIR core 6.9.12), aligning every `hapi-fhir-*` and `org.hl7.fhir.*` module.
   - Change no Synthea source first. If compilation or the exporters need a source change, **stop** and bring the owner the choice: a minimal documented patch or an upstream contribution. A fork is not the first option.
   - Build at the tag commit, not `a07a6555`, and record the difference.
3. **D only inside C:** never patch the released fat jar.
4. **E only as temporary validation** of downstream steps, labelled as such.
5. If C cannot remove every known Critical, the generator stays **blocked**. There is no waiver and no gate change.

## 8. Supply-chain procedure (future; not executed)

| Step | Now, statically | Needs a future authorization |
|---|---|---|
| Source pin | tag `0185c09e`, `build.gradle` SHA-256 recorded | clone at the commit |
| Hashes | asset digest equals the pin | full jar or source-archive hash recomputation |
| Direct and transitive dependencies | declared list and gaps (§4) | `gradle --write-verification-metadata sha256` plus `dependencyLocking`; verification at each build |
| Build dependencies and plugins | wrapper 9.2.1 has **no `distributionSha256Sum`**; plugins shadow 8.3.9, checkstyle, jacoco, signing; a snapshot repository is declared | pin the wrapper checksum and plugin versions; remove the snapshot repository from the build |
| Java | 17 source, JDK 17 build | pinned JDK image by digest |
| Base image | the current generator image builds `FROM` the pipeline image plus apt `openjdk-21` | a digest-pinned JRE base; no download at build (SG0 acquisition, then copy) |
| Licences | Apache-2.0 for the repository; embedded licences mostly `NOASSERTION` | a licence inventory of the built jar |
| SBOM | Syft misses components without `pom.properties` | Syft **plus** an embedded-component inventory from the Gradle dependency graph (`pdr.embedded-components/1.0`); relevant unknowns block |
| Provenance and reproducibility | tag-versus-jar gap recorded | two independent builds with an identical jar hash, provenance record |
| Scans | historical only | Grype conventional and compiled, DB < 24 h old, zero Critical and zero KEV |
| Gate | policy unchanged | SG0–SG3 records, SG4 signed approval, SG5: **blocked until SIGN.3 under alternative 1** |
| Approval | — | human review of the summary (doc 48 §10) |

## 9. Functional equivalence plan (future; not executed)

**Baseline:** upstream v3.10.0 with Synthea v4.0.0. Seed 42, clinician seed 42, population 500, reference and end date 20260928, Texas/Austin.

**Historical result** (`synthea-equivalence.json`, confirmed now):
- 24 files and 609 078 records; 0 duplicate occurrences;
- per-file multisets equal across 3 runs;
- byte equality fails even between two runs of one image, because record order varies.

These numbers do **not** prove anything about a new generator.

**Future comparison**, reference jar against candidate jar, with the same parameters:
1. Per file, the record count and the **raw record multiset** (`Counter` over bytes).
2. If (1) differs only because of serialization: compare canonical JSON per record (sorted keys, no value change). Business fields are never normalized.
3. Per resource type:
   - identifiers, with a `Patient`/`Encounter` mapping check;
   - reference integrity (every `reference` resolves within the output);
   - the distribution of codes, clinical values and quantities;
   - event dates, ordering and duration;
   - duplicates.
4. FHIR R4 validation of a sample per type, with the same validator for both sides.

**Classification**

| Class | Condition |
|---|---|
| **Equal** | step 1 equal |
| **Equal modulo serialization** | step 2 equal, the serializer difference documented, steps 3–4 equal |
| **Divergent** (reprovação) | any difference in counts, identifiers, references, values or dates |
| **Inconclusive** | non-determinism beyond record order, missing files, or a validator disagreement |

Order variation alone is never divergence. Any semantic change goes to the owner. Upstream is not changed; a different jar is a recorded GCP-side deviation.

## 10. Decision matrix

| Criterion | A | B | C (recommended) | D | E |
|---|---|---|---|---|---|
| Security (known Criticals) | none removed [D] | none removed | all 6 known advisories addressed by the version lines [D]; current count unknown [P] | partial [P] | generator not run; Criticals remain |
| Functional compatibility | n/a | same as upstream | unknown until §9 [P] | unknown, high risk [P] | equal by construction, static |
| Reproducibility | release jar not built from the tag [M] | same | achievable with verification metadata [E] | poor | n/a |
| Provenance | no signature [D] | same | own build with provenance record [E] | poor | recorded hashes only |
| Deviation from upstream | none | none | jar differs (recorded deviation) | jar differs | data reused |
| Effort | — | — | medium to high [E] | low build, high validation [E] | low [E] |
| Future maintenance | — | — | rebase on each Synthea release [E] | high | none |
| AWS/GCP/Azure portability | neutral | neutral | neutral (Java jar, image by digest) | neutral | neutral |
| Residual risk | Critical | Critical | serializer or semantic drift; GraalVM and unidentified components | unsupported binary | no regeneration |
| SIGN.3 dependency | — | — | building and scanning need SG2 build authorization; **running for §9 needs SG5, so it is blocked until SIGN.3** [B] | same | none |

## 11. Evidence

`docs/evidence/a24b-generator-static/`, produced by `tools/images/generator_static_evidence.py` through `safe_publish`:

| File | Class |
|---|---|
| `historical-criticals.json` | historical-measured |
| `jar-inventory.json` | static-measured plus documentary |
| `alternatives.json` | documentary (releases, `build.gradle` comparison, HAPI and FHIR core lines, advisory queries with their time) |
| `provenance.json` | sources and external inputs, each with SHA-256 and origin |
| `MANIFEST.json` | — |
| `SANITIZATION-REPORT.json` | 0 replacements |

Two adjustments avoided sanitizer false positives without weakening the sanitizer:
- a key was renamed `release_signing`;
- non-Critical advisory ranges with four-part versions were omitted, keeping id, CVE, severity and date.

No new scan is presented. The historical files under `v0.3.0` are unchanged.

## 12. Phase 2 acceptance criteria (proposal)

1. A build of tag `0185c09e` with verified dependencies (`verification-metadata.xml` sha256 plus locking), a checksummed wrapper, plugins pinned, no snapshot repository and a digest-pinned JDK.
2. Two independent builds produce the same jar SHA-256.
3. SBOM plus an embedded-component inventory with no relevant unknown component. FreeMarker, GraalVM, CQL and OkHttp are identified.
4. Grype, conventional and compiled, with a DB less than 24 h old: **0 Critical, 0 KEV**. High findings are reported.
5. SG0–SG3 records pass; image by digest; signed SG4 approval; SG5 run in an isolated network with write-only output. Today these depend on SIGN.3 [B].
6. Equivalence §9: "equal", or "equal modulo serialization" with owner acceptance. "Divergent" or "inconclusive" reprove.
7. Deviation record against upstream v3.10.0; no change to upstream.

## 13. Blockers and hypotheses

- **[B]** No official fixed release.
- **[B]** Running a candidate generator needs SG5, which is blocked by alternative 1 until SIGN.3.
- **[P]** HAPI 8.x needs Synthea source changes. Unknown until a build is authorized.
- **[P]** The advisory database's silence on the fixed lines means a clean scan. Only a new scan decides.
- **[P]** The okhttp-transitive versions (Kotlin 1.6.20, okio 3.0.0).
- **[D]** GraalVM advisories may live outside the GitHub database.
- Not verified: whether the 2026-12-11 dataset still exists on disk (not searched).

## 14. Phase 1.1 review (2026-12-15)

- **Merge:** PR #18 was merged at the authorized head `808f26f` as `bca92e1`. Tree equal, history linear.
  `main` CI run 49671699585 green.
- **Tests:**

| Run | Collected | Passed | Skipped | Expected failures | Unexpected failures |
|---|---|---|---|---|---|
| Local | 1101 | 1092 | 8 | 1 | 0 |
| PR CI | 1101 | 1090 | 10 | 1 | 0 |
| `main` CI | 1101 | 1090 | 10 | 1 | 0 |

  The only expected failure is EEF-18.
- **Hash of the whole jar.** The four identities are:
  - A, the vendor's asset digest;
  - B, the Dockerfile pin;
  - C, the upstream script.

  A, B and C agree. D, a recomputation over the whole jar's bytes, was **not done in phase 1**: the jar was
  read by HTTP Range only. The only historical support is indirect: the Dockerfile's `sha256sum -c` step in
  the 2026-12-11 build, inferred from the existence of image `ec612c6d…`, with no log published.
- **Omitted ranges.** Version ranges were omitted for 50 advisory entries that are **not Critical**. Id, CVE,
  severity and date were kept, and the 18 Critical entries keep their full ranges.
  - They do not matter for the Critical gate.
  - They can be recovered by advisory id.
  - The 9 raw inputs, whose hashes are in `provenance.json`, are kept outside the repository with matching
    hashes (9/9).
- **Proposal (not implemented here).** Republish the A-24b evidence with the structured representation
  that A-25 introduces in `tools/images/hapi_static_evidence.py` (`structured()`): four-part versions stored
  as integer parts, coordinates as separate fields. All ranges are then kept and the sanitizer is unchanged.
  This needs its own authorization.
- **Effort:** review and merge about 3 min (23:13:42Z to 23:16:34Z), plus the report. `main` CI 1 min 23 s.
