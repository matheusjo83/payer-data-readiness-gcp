# 52. A-27 phase 1: Synthea compatibility, FHIR dependencies and generator JRE (static)

Status: **static investigation only (2026-12-16).** It builds on A-24b (doc 49) and A-25 (doc 50) without
repeating them. Nothing was run:
- no Java, JAR, Gradle or Maven;
- no container, build, pull or scanner.

Trust-boundary alternative 1 stays, real approvals stay disabled, and the zero Critical gate has no exception.
Cloud cost: USD 0.00.

Labels:

| Label | Meaning |
|---|---|
| **[M]** | measured now: bytes or text read from the artifact or source |
| **[H-M]** | historical-measured: the 2026-12-11 SBOM and scan, not re-run |
| **[D]** | documentary: official metadata, release notes or advisory data at the query time (2026-12-16) |
| **[I]** | inferred |
| **[E]** | estimate |
| **[Pr]** | proposed, not approved |
| **[P]** | hypothesis |
| **[B]** | blocked |

Evidence: `docs/evidence/a27-synthea-compat/` (§15).

HAPI here means the **library inside the generator**. ADR 0017 concerns the HAPI FHIR **Server** (HAPI 9). It
does not authorize moving Synthea to HAPI 9, and the two artifacts' security results are never mixed.

## 1. Baseline (unchanged)

| Item | Value | Label |
|---|---|---|
| Synthea | v4.0.0, tag commit `0185c09ea9d10a822c6f5f3ef9bdcbcbe960c813`; `build.gradle` SHA-256 `72255331…`, equal to A-24b | M |
| Release jar | `synthea-with-dependencies.jar`, 201 164 144 bytes, SHA-256 `ed43c20a…e6ecc1`, recomputed over the whole file and equal to the Dockerfile and upstream pin. This closes A-24b identity D (doc 49 §14). | M |
| Jar build | Build-Version `v3.4.0-18-ga07a65555` (one commit before the tag), Gradle 9.2.1, Build-Jdk 17.0.18 | M |
| HAPI FHIR (library) | 6.1.0 | M |
| FHIR core | 5.6.36, transitive through HAPI 6.1.0 | M |
| commons-text | 1.9, direct | M |
| FreeMarker | 2.3.31 (`freemarker/version.properties`; no `pom.properties`) | M |
| GraalVM polyglot and Truffle | 25.0.1 (`META-INF/graalvm/*/version`) | M |
| ICU4J, not shaded | ICU 69, from the data directory name `icudt69b`; 5 234 entries, no Maven metadata. **New blind spot, not in A-24b.** | I |
| JRE | `openjdk-21-jre-headless 21.0.13.1+2-1~deb13u1` (Debian 13, trixie-security), from an unpinned `apt-get install` in the generator Dockerfile | H-M |

Identity is kept as measured, declared, inferred or unknown (§7).

## 2. APIs used by Synthea

What was inspected [M]:
- **Source:** the source tree at the tag, read as text: imports, fully qualified references and dynamic
  references.
- **Jars:** HAPI 6.1.0 and 8.10.3, and FHIR core 5.6.36 and 6.9.12, from Maven Central, SHA-1 verified.
  Their class tables were read, and for the classes the generation path calls, the public method
  descriptors, parsed from class-file bytes. Nothing was loaded.

| Scope | Documentally compatible | Potentially compatible | Incompatible | Operational validation | Unknown |
|---|---|---|---|---|---|
| Main code (362 APIs) | 4 | 354 | 3 | 1 | 0 |
| Test code only (28 APIs) | 0 | 28 | 0 | 0 | 0 |
| Of which on the generation path (134) | 2 | 131 | 0 | 1 | 0 |

- **Generation path** [I]: `FhirR4`, the hospital and practitioner R4 exporters, `Exporter`, `ExportHelper`,
  `ClinicalNoteExporter` and `FhirR4PatientHome`. It is read from the upstream v3.10.0 `synthea.properties`
  (FHIR R4 bulk export, US Core default on, hospital and practitioner exports on). It is not proven by a
  reachability analysis.
- **Documentally compatible:** `FhirContext`, `XhtmlNode`, `HapiWorkerContext` and `FhirPathR4`. Every public
  descriptor they use exists unchanged in 8.10.3 [M].
- **`IParser`:** its signatures are unchanged, but serialization output (field order, narrative, numbers) is
  decided only by generating and comparing records (§13).
- **Incompatible:** `org.hl7.fhir.r4.utils.FHIRPathEngine`, `org.hl7.fhir.r4.model.ExpressionNode` and
  `ExpressionNode.Kind`. They moved to `org.hl7.fhir.r4.fhirpath`; method names and arities are the same, but
  the types moved, so the change is binary-incompatible [M]. One file uses them, the Flexporter's
  `CustomFHIRPathResourceGeneratorR4.java`, which is not on the generation path.
- **Potentially compatible:** the class exists in the candidate version. Member-level behaviour was not
  checked and nothing was compiled.
- **Coverage gaps:** `Class.forName` (6 files, including `FhirR4` and `State`), `ServiceLoader` (`Exporter`)
  and reflection (`StaticFieldConfig`) resolve names at run time. They are listed, not resolved.

Nothing here proves compatibility. Compilation and §13 decide.

## 3. FHIR core alone versus a HAPI move

| Fact | Label |
|---|---|
| The Critical FHIR core advisories have one fixed line each: 6.9.0, 6.9.4 and 6.9.10 (CVE-2023-24057 was already fixed in 5.6.92). No 5.6.x backport of the 2026 fixes is listed. | D |
| Core 6.9.10 and 6.9.12 are built against `hapi-fhir-base` 8.4.0 and 8.10.0 and Java 17. Their `r4` and `utilities` modules depend on `hapi-fhir-base`. | D |
| No HAPI 6.x or 7.x ships core ≥ 6.9.0: 6.10.5 has 6.1.2.2 and 7.6.1 has 6.4.0. | D |
| HAPI 8.10.0 has core 6.9.4.1 (< 6.9.10). **8.10.1, 8.10.2, 8.10.3 and 8.12.1 have 6.9.12.** 9.0.1 has 6.10.3. | D |

Alternative A, core ≥ 6.9.10 under HAPI 6.1.0, is **not viable** [D]. The build would either resolve
`hapi-fhir-base` to 8.x, which is no longer HAPI 6.1, or force 6.1.0 under classes compiled for 8.x, an
unsupported mix. The smallest sufficient HAPI is **8.10.1**; the line's latest patch is 8.10.3.

## 4. commons-text and FreeMarker

- **commons-text:**
  - Version path: 1.9, fixed in 1.10.0, latest 1.15.0 [D].
  - Synthea's source uses only `WordUtils.capitalize`, in two exporters that are disabled upstream. It
    does not use `StringSubstitutor`, the vulnerable class [M].
  - The 1.10.0 release notes list no `WordUtils` change [D]. HAPI 8.10.x itself manages 1.10.0 [D].
  - Low semantic risk [P].
- **FreeMarker:**
  - Version path: 2.3.31, fixed in 2.3.35 (also the latest) [D].
  - **It is on the generation path:** with US Core on (the default), `FhirR4` calls `ClinicalNoteExporter`
    for every encounter, and the note text goes into the exported records [M].
  - Synthea pins `incompatible_improvements` 2.3.26 and loads templates through `ClassTemplateLoader` [M].
  - 2.3.35 adds the traversal check to exactly that loader [D].
  - 2.3.33 changes `DefaultObjectWrapper` (`GenericObjectModel` instead of `StringModel`) regardless of
    `incompatible_improvements` [D]. Note text could change. Only record comparison decides [P].
- **Distinctions kept:** "version fixed for an advisory", "no advisory found in the queried source" and "artifact
  scanned and approved" are different things. Only the first two are established here.

## 5. GraalVM and components of unknown or uncertain identity

| Component | Identity | Status |
|---|---|---|
| GraalVM polyglot, Truffle, js, regex 25.0.1 | confirmed [M] | used by the Flexporter JavaScript and the Graphviz fallback, not by generation. No GitHub advisory for the modules queried [D]. Oracle CPU entries for "GraalVM for JDK" are not mapped to these Maven artifacts. Dependent on later verification; latest is 25.6.5.1 [D]. |
| GraalVM shadowed icu4j and xz | inferred | dependent on later verification |
| `libtruffleattach`, 5 platforms | inferred (Truffle 25.0.1); native files not read | dependent on later verification |
| ICU4J, not shaded (ICU 69) | inferred | no advisory for `icu4j` 69.1 [D]; latest 79.1; **new blind spot** |
| json-path 2.7.0 and json-smart 2.4.7 | confirmed | json-smart High (§6) |
| CQL engine 2.0.0 and cqframework 2.1.0 | confirmed (`build.gradle`) | used by module expressions; no advisory found [D] |
| OkHttp 4.10.0, Kotlin stdlib, okio | OkHttp confirmed; Kotlin and okio inferred | terminology client, off by default |
| `SimulationCoreLibrary_v1.5_slim.jar` | **unknown** (local file dependency) | physiology, off by default; blocks a complete inventory |
| `export/cms_uat_map.zip`, `cms_uat_provider_map.zip` | not applicable: data archives, 3 and 2 entries, no classes [M] | — |
| `com.ctc.wstx.shaded.msv`, `com.google.thirdparty.publicsuffix` | inferred (inside Woodstox and Guava) | — |

`archive_inventory` (unchanged, in default and `--strict` modes) over the release jar [M]:
- **Counts:** 73 461 entries; 60 048 classes; 110 `pom.properties`; 5 native files; 63 relocated packages;
  2 nested data archives; 0 case-only collisions.
- **Completeness:** `incomplete` in both modes, with no structural gap:
  - `component_identity_unknown`: 2;
  - `native_library_identity_unknown`: 1;
  - `relocated_packages_identity_unknown`: 1.

An incomplete inventory is not an absence of vulnerabilities.

## 6. Critical and High reconciliation

The unit is the advisory/component pair. Scanner occurrences are reported separately and never added in.

| Measure | Critical | High |
|---|---|---|
| Historical occurrences [H-M] | 17 | 70 |
| Pairs | 18 (17 scanned + FreeMarker, static) | 70 |
| Advisories | 6 | 32 |
| Pairs addressed by the candidate version lines (FHIR core 6.9.12, commons-text 1.10.0, FreeMarker 2.3.35) [D] | **18** | 48 |
| Pairs that need their own version decision [D] | 0 | 22 |
| KEV | 0 (A-24b query) | 0 |

The 22 High pairs are jackson-databind (5), commons-compress (4), xstream (4), jackson-core (3), and one each
for commons-beanutils, commons-io, guava, json-smart, snakeyaml and ucum.
- **May rise transitively:** HAPI 8.10.3 brings newer jackson, commons-io, commons-compress, ucum and
  commons-beanutils, but Gradle's effective versions are known only from a locked graph [P].
- **Need an explicit change:**
  - guava: fix 33.7.2, but HAPI manages 33.2.1;
  - snakeyaml 1.33 → 2.0: a major version, and a direct Synthea dependency;
  - json-smart, through json-path;
  - xstream.

High findings do not block the Critical gate. They are reported. Every row is in `vulnerabilities.json`.

This is documentary: not a scan.

## 7. Generator JRE

The A-25 method is reused. Each OpenJDK advisory CVE (2026-10-20, 10-21, 10-24 and 11-17) was matched against
the exact installed Debian build [D].

| Status | CVEs |
|---|---|
| fix named in the Debian changelog of the installed build lineage (`21.0.13.1+2-1` → `~deb13u1`, a rebuild for trixie) | 47 |
| Debian tracker names `21.0.13.1+2-1~deb13u1` as fixed; not named in the changelog (CVE-2026-114820, CVSS 9.1; CVE-2026-101516) | 2 |
| not applicable: Java 21 not marked in the advisory risk matrix | 11 |
| not applicable: OpenJFX is not part of `openjdk-21-jre-headless` | 7 |
| **not proven** | **0** |

Both CVSS 9.1 issues are documented as fixed for this build. CVE-2026-91403 is named in the changelog
(21.0.13.0.3). CVE-2026-114820 is fixed according to the tracker only.

These are maintainer claims about the build lineage, not a test of the binary. Later advisories were not read.

| | A. Debian package, pinned | B. Temurin JRE tarball, pinned |
|---|---|---|
| Vendor and build | Debian `21.0.13.1+2-1~deb13u1`, trixie-security [H-M/D] | Adoptium `jdk-21.0.13.1+2`, SHA-256 `18f44fab…`, signature published [D] |
| Patch evidence | per CVE: changelog or tracker, exact version [D] | **not proven**: no per-CVE mapping read; version order alone not accepted |
| Reproducibility | today's `apt-get install` is **unpinned**. Pin the exact version; a snapshot archive is needed for rebuilds [Pr]. | tarball by hash: high |
| Compatibility | Java 21 runs Synthea's Java 17 bytecode (today's state) [M] | same |
| Scanner coverage | Debian feed (dpkg matcher) | none for a tarball JRE (A-25 §4.1) |
| Licence and maintenance | GPL-2.0 with Classpath Exception; Debian security team | same licence; Adoptium |
| Portability | Debian base on every cloud | any Linux base |

**Recommendation:**
- **Main [Pr]:** A, with the version pinned and the per-advisory check repeated at build time.
- **Contingency [Pr]:** B, only after patch evidence for that build.
- No Dockerfile or lock is changed here.

## 8. Code changes (identified, not made)

| File | Reason | Without code? | Complexity | Semantic / equivalence impact | Authorization |
|---|---|---|---|---|---|
| `export/flexporter/CustomFHIRPathResourceGeneratorR4.java` | `FHIRPathEngine` and `ExpressionNode` moved to `org.hl7.fhir.r4.fhirpath` | no: excluding Flexporter from the build is also a source change | low: imports only [M] | none on the generation path [P] | needed |

Possibly more [P], decided only by compilation:
- model or member-level changes in the 354 "potentially compatible" APIs;
- snakeyaml 2.0, if the major version is chosen.

There is no functional fork.

## 9. Decision matrix

| Criterion | A: core only | B: HAPI 8.10.x | C: HAPI 8.12.1 | D: code changes |
|---|---|---|---|---|
| Known Critical coverage | unproven mix [P] | 6/6 advisories [D] | 6/6 [D] | none alone |
| Documentary compatibility | incompatible coupling [D] | 359/362 main classes; 1 file [M] | expected as B [P] | 1 file [M] |
| Deviation from upstream | unsupported | versions + 1 import | larger version jump | recorded patch |
| Semantic risk | high | medium: serializer and narrative 6.1 → 8.10 [P] | medium to high [P] | none on the generation path |
| Reproducibility | poor | locked graph achievable [E] | same [E] | n/a |
| Build complexity | high | medium | medium | low |
| Maintenance | unsupported | 8.10 patch line [D] | current 8.x line | per release |
| Portability | neutral | neutral | neutral | neutral |
| Effort | n/a | medium [E] | medium to high [E] | low [E] |
| Reversibility | n/a | high (baseline kept) | high | high |
| Missing evidence | n/a | compile, scan, records [B] | same [B] | compile [B] |

## 10. Candidate strategy

- **Main [Pr]: B.** Rebuild tag `0185c09e` with:
  - HAPI 8.10.3 on every `hapi-fhir-*` module (FHIR core 6.9.12);
  - commons-text ≥ 1.10.0;
  - FreeMarker 2.3.35;
  - the one-file Flexporter import change.

  The 22 High pairs get explicit version decisions in the locked graph.
- **Contingency [Pr]: C.** The same on HAPI 8.12.1. If neither compiles, or neither passes §13, the generator
  stays **blocked**. There is no waiver.
- **Approval:** none of this is approved operationally.

## 11. Supply-chain plan (future, not implemented)

1. **Source:** commit `0185c09e`, not the release jar's `a07a6555`.
2. **Dependencies:** Gradle dependency locking plus `verification-metadata.xml` (SHA-256); Maven Central only;
   no snapshot repository and no dynamic versions.
3. **Toolchain:**
   - wrapper 9.2.1 with `distributionSha256Sum`, which is absent today;
   - plugins pinned;
   - JDK 17 image by digest.
4. **Hermetic build:** network off after SG0; two independent builds with an equal jar SHA-256.
5. **Inventory:**
   - SBOM;
   - `archive_inventory --strict`;
   - the Gradle graph;
   - unknown components named;
   - a licence inventory and a provenance record.
6. **Security Gate stages, each with its own authorization:**
   - SG0: acquisition;
   - SG1: inspection before the build;
   - SG2: build authorization;
   - SG3: image as data, with the scan;
   - SG4: signed authorization, which needs SIGN.R;
   - SG5: before any run, which needs SIGN.3.
7. **Scan criteria:** zero Critical and zero KEV.

## 12. Regression and equivalence plan (future, not executed)

**Reference:** 24 files and 609 078 records; seed 42; clinician seed 42; population 500; reference and end
date 20260928; Texas/Austin. Only the normalizations already authorized apply (record order; canonical JSON key
order, doc 49 §9).

**Comparisons:**
- **Files and records:** file identity and count; records per file; the multiset of raw records; canonical
  content; duplicates.
- **FHIR content:** referential integrity; patient identity; resource types and cardinality; terminologies and
  codes; dates; references; serialization semantics; relevant distributions.
- **Downstream:** ingestion and downstream processing; the A-23 matrix.
- **Repetition:** two independent builds and two generations per build, when authorized.

**Classes:** equal; equal modulo serialization (with the owner's acceptance); divergent; inconclusive.
- Record-order differences are not divergence.
- Any content difference goes to the owner.
- No new normalization.
- No equivalence is declared here.

## 13. Closure criteria (brief §17)

| # | Criterion | State |
|---|---|---|
| 1 | Relevant APIs classified | done: 390, 0 unknown (§2) |
| 2 | Known Critical and High in scope classified | done: 18 + 70 pairs (§6) |
| 3 | Unknown components recorded | done (§5) |
| 4 | JRE patches proven or marked not proven | done: 49 proven by changelog or tracker, 0 not proven; Temurin not proven (§7) |
| 5 | Main and contingency justified | done (§10) |
| 6 | Code changes identified | done: 1 file, more possible on compilation (§8) |
| 7 | Regression plan | done (§12) |
| 8 | Residual gaps classified | done (§14) |
| 9 | Evidence and provenance complete within the declared scope | done (§15) |
| 10 | No operational restriction violated | done |

## 14. Blockers and residual hypotheses

- **[B]** Compilation, scan and record comparison all need SG2, SG3 and SG5. Running needs SIGN.3.
- **[P]** Serializer and narrative differences between HAPI 6.1 and 8.10. Future test: §12 canonical and
  semantic comparison.
- **[P]** FreeMarker object-wrapper change in note text. Future test: §12 on `DocumentReference` and
  `DiagnosticReport` content.
- **[P]** Member-level changes in model classes. Future test: compilation.
- **[P]** Effective transitive versions. Future test: locked Gradle graph.
- **[I] or unknown:** GraalVM shadowed libraries, `libtruffleattach`, ICU4J 69 and `SimulationCoreLibrary`.
  Future test: SBOM plus `--strict` inventory of the built jar, and advisory checks outside GitHub.
- **[D-limit]** OpenJDK advisories after 2026-11-17 were not read. Advisory databases are not scans.

## 15. Evidence

`docs/evidence/a27-synthea-compat/` holds 11 files, produced through `safe_publish` by
`tools/images/synthea_compat_evidence.py`. The sanitizer made 0 replacements.

| File | Content |
|---|---|
| `baseline.json` | identities, release jar hash, declared dependencies |
| `jar-inventory.json` | `archive_inventory` default and strict over the release jar |
| `api-matrix.json` | 390 APIs, method signatures, dynamic references, coverage limits |
| `fhir-lines.json` | HAPI and FHIR core coupling from the POMs |
| `vulnerabilities.json` | Critical and High pairs, candidate classification, advisory queries |
| `runtime-java.json` | per-CVE JRE evidence, Temurin alternative |
| `libraries.json` | FreeMarker, commons-text, GraalVM and unknown components |
| `decision.json` | alternatives, matrix, code changes, supply chain, regression plan, recommendation |
| `provenance.json`, `MANIFEST.json`, `SANITIZATION-REPORT.json` | sources, jars, inputs with SHA-256 |

What stays outside the repository (`~/.cache/pdr-a24a-runs/a27_1/`), with hashes in `provenance.json`:
- 57 inputs, including 10 byte-identical copies of A-25 and A-24b inputs;
- 20 Maven jars;
- the source tree;
- the release jar.

The builder has 8 synthetic-fixture tests and the published evidence 8 consistency tests, in
`tests/test_a27_synthea_static.py`.

## 16. Related records

- **ADR 0018:** DuckDB alternative D, formalized as candidate only.
- **A-26 phases 1.3–1.5:** the approvals, effort, status and work log records are incorporated in this PR.
