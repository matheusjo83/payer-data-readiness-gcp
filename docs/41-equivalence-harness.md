# 41. Functional-equivalence harness 0.5-01 (A-22)

Status: offline implementation; first local run done. **0.5-02 is NOT done**: §11 is its preliminary
inventory. Nothing here called a cloud API, created a resource or touched billing. The global verdict
of the local run is **not shown equivalent** (inconclusive), because blocked and not executed cases are
kept. Labels: [M] measured, [R] retrospective, [S] simulated, [D] documented, [P] pending.

Code: `tools/equivalence/` (package), `tests/test_equivalence_harness.py` (71 tests). Evidence:
`docs/evidence/equivalence-0.5-01/` (run record, CEC document, kit report, inventory, adversarial
results). Method: doc 08, which this document implements for the local level.

Update 2026-12-14 (A-23): the reference side now runs by default in the reference image
`pdreq-reference:v3.10.0` (Python 3.12.16, the candidate's patch), rebuilt by
`tools/equivalence/reference_env.py`; the host venv is a control (`--reference-python`). Preconditions
are probed on both sides; files of the image user are released before cleanup. The opt-in
integration test is now `PDR_EQ_INTEGRATION=1`. The 0.5-02 matrix and campaign are doc 42; §11 below
is superseded by doc 42 §5.

## 1. Baseline and preflight

- Preflight (A-22 §1) [M]: `main` at `89d69d9` (PR #10), clean tree, one worktree, no open PR,
  ruleset active with 4 required checks and no bypass, v0.4.0 Latest, kit 1.0.0, adapter 1.0.1.
- Branch `equivalence-harness-offline` from `89d69d9`.

## 2. Upstream reference integrity

- Pin (upstream.lock): `matheusjo83/payer-data-readiness` **v3.10.0**, commit
  `659ffa0de138ac3d9293a1387317a6646c96acaa`, annotated tag object `c1abc16`. Never upstream `main`.
- Reference copy [M]: a shallow clone of the tag in a private scratch directory outside the active
  repositories, made read-only (`chmod -R a-w`). The owner's checkout was not touched (no pull, checkout,
  reset, clean or write). `HEAD` = `659ffa0`; the tag object and `git ls-remote` agree with the lock;
  340 tracked files; `git archive HEAD | sha256sum` =
  `25855e9fdeedf42258c467d1736ae44e7c8944359dcfaa4f368499fde7dc6be6`.
- Each harness run refuses any other commit (`provenance.check_baseline`). Each case works on its own
  `git archive` export of the copy, so the copy is never written.
- Reference interpreter [M]: a local venv on Python 3.12.15 with upstream's `requirements.txt` exactly
  as pinned (duckdb 1.5.6, dbt-core 1.12.5, dbt-duckdb 1.11.0, psycopg 3.3.6, splink 5.0.0,
  pyarrow 25.0.1, pyjwt 2.15.1, cryptography 50.0.2). Exception to doc 08 §1: the reference ran on the
  local machine, not on a GitHub-hosted runner (no workflow run is authorized).
- SQL on FHIR suite: `FHIR/sql-on-fhir.js@0821b673346bb859658dfc65f6b4808c23e028db` (upstream's pin),
  fetched once at that commit, staged read-only and given to both sides. Neither side has network
  access during the run. The suite's tree digest is in the run record.

## 3. Functional and reuse inventory

`tools/equivalence/inventory.json` (30 rows) is the single source for the record, this document and
§11. Every row names the upstream artifact (path or Makefile target in the baseline), the candidate
artifact, comparator, criterion, dependency, reuse class and state. Nothing is listed that the
baseline does not contain.

| State in 0.5-01 | Rows | Reuse class | Rows |
|---|---|---|---|
| measured here | 9 | reusable | 16 |
| blocked (gate named) | 11 | blocked | 6 |
| not executed (reason) | 8 | adapt | 3 |
| not applicable (reason) | 2 | limited | 2 |
| | | gcp_specific | 2 |
| | | missing | 1 |

Covered areas: PostgreSQL/wal2json, CDC, DuckDB/DuckLake, dbt, Splink, Synthea, HAPI, SQL on FHIR
(conformance and view parity), CARIN BB, PDex, Provider Access, Payer-to-Payer, CRD/DTR/PAS, SMART,
platform security, FHIR validation, reference integrity, incremental processing, deduplication,
recovery, idempotence, evidence packages, performance, orchestration, code identity and dependencies.

**X12 278 is NOT APPLICABLE** (INV-29). Upstream implements Da Vinci PAS over FHIR. The X12 code
systems that appear inside FHIR resources (`fhir/provider_ehr.py`, `fhir/validate.py`: X12 306,
98, 1365, ...) are codings, not an X12 278 implementation.

Reused [D]: `tools/images/dataset_equivalence.py` (canonical JSON, imported by the comparators), the
pdr-step runtime image as the candidate, `docs/evidence/v0.3.0/images/synthea-equivalence.json` as
retrospective evidence, EEF (contract, kit report, manifest), EEF-20 `EvidenceSanitizer` and A-21
`safe_publish`. Ideas taken from upstream, with no code copied: `EXCEPT ALL` both ways
(`scripts/terminology_equivalence.py`), provenance classes of evidence facts (`scripts/evidence.py`).

## 4. Harness contract and states

Run record schema `pdr.equivalence/1.0` (`tools/equivalence/contract.py`):

- run id, harness version, window, host, isolation and cleanup;
- baseline (the pin and the verified head) and candidate (image and image id);
- seeds, dataset with its class, configuration, versions, dependencies;
- cases, each with inputs (argv), outputs (reports with SHA-256), comparator, criterion,
  normalization, state, evidence class and result;
- global verdict, provenance, limitations.

`contract.validate` refuses:
- an EQUIVALENT case with no evidence;
- a BLOCKED case without its gate;
- an INCONCLUSIVE, NOT_EXECUTED or NOT_APPLICABLE case without a reason;
- a performance case (dimension E) marked equivalent or divergent;
- duplicate cases;
- a verdict that does not follow from the cases.

Dimensions are kept apart:
- A: data.
- B: semantic.
- C: functional.
- D: operational behaviour.
- E: performance. Values only, never a pass criterion.
- F: security. Platform controls are differences, never equivalences.

Equivalence of one dimension never implies another, and data equivalence does not prove full
equivalence.

| State | Meaning | doc 08 class | CEC outcome/status |
|---|---|---|---|
| equivalent | criterion run on verified artifacts and met | EQUIVALENT (locally) | passed / validated_offline (simulated: passed / simulated) |
| divergent | criterion run on verified artifacts and failed; difference kept | NOT EQUIVALENT | failed / failed |
| inconclusive | ran but cannot decide (infrastructure failure, unreadable or partial artifact, integrity failure, precondition) | NOT SHOWN EQUIVALENT | partial / partial |
| not_executed | no pair to compare yet | PENDING VALIDATION | not_run / not_collected |
| blocked | cannot run under current gates (gate named) | PENDING VALIDATION (blocked) | not_run / pending |
| not_applicable | nothing to compare (reason) | NOT APPLICABLE | not_run / not_applicable |

Global verdict (`states.aggregate`):
- **Divergent** if any case diverged.
- **Equivalent** only if every applicable case is equivalent, at least one case ran, and none is
  simulated.
- **Inconclusive** otherwise.

The lists of divergent, blocked (with gates), not executed, inconclusive and simulated cases are
always kept. These rules follow:
- missing evidence is never equivalent;
- an infrastructure failure is never a divergence;
- a simulated pass never validates a real run.

## 5. Comparators

`tools/equivalence/compare.py`. Every comparator returns `equal`, a `level` and details. Unreadable
input raises `Unreadable`, which makes the case inconclusive; it never makes it divergent.

| Comparator | Covers | Level |
|---|---|---|
| `binary` | byte equality (SHA-256) | binary |
| `json_semantic` | canonical JSON: key order and whitespace ignored; types, nulls and array order kept; path-level differences | semantic |
| `records_multiset` | NDJSON multiset: order ignored, duplicates counted, missing and extra counts | binary or semantic |
| `tables` | schema (names, types, nullability, order), null violations, counts, key uniqueness and duplicates, `EXCEPT ALL` both ways | structural + semantic |
| `referential` | orphan foreign keys | structural |
| `aggregates` | named aggregates, exact; a tolerance only if declared per name **with a justification** (refused otherwise) | semantic |
| `dbt_results` | per node status and failures; timing and execution metadata excluded (dimension E) | semantic |
| `fhir_resources` | FHIR NDJSON multiset; records without `resourceType` are unreadable | semantic (FHIR) |
| `validation_summary` | errors, warnings and information per profile, exact | semantic |
| `api_checks` | per check: method, path, HTTP status, outcome; the kind of difference is named | semantic |
| `authorization` | allow/deny per principal, action and resource; **widened** access listed | semantic |
| `logs_outcomes` | outcome lines of self-tests, unittest `-v` per-test outcome by name, test count, result line, exit code; a log without any outcome is unreadable (no false equivalence) | semantic (check outcomes) |
| `normalized_text` | the whole log after the declared rules, line by line, plus exit code (deterministic summaries) | semantic (normalized text) |
| tree listing (`run.tree_compare`) | path and SHA-256 of every file; reports the raw binary difference and the difference after the declared rules | binary + semantic |

No arbitrary tolerance exists. Floats are compared exactly unless a case declares otherwise, and no
case in this run declares a tolerance.

## 6. Normalization rules

`tools/equivalence/normalize.py`:
- Rules are opt-in per case; an unknown id is refused.
- A rule that names a protected business field (identifiers, codes, systems, values, amounts,
  statuses, outcomes, counts, references, dates, `resourceType`, ...) is refused.
- Every application is counted and the counts are kept in the result, so over-matching is visible.
- Tests: `Normalization` in the test file, positive and negative for each rule.

| Rule | Scope | Fields | Justification | Masking risk |
|---|---|---|---|---|
| `tmp-paths` | text | `/tmp/tmpXXXX` random component | tempfile names differ per run | low: the rest of the path stays |
| `workdir-paths` | text | the two checkout prefixes passed by the runner | each side runs in its own directory | low: only the declared prefixes |
| `unittest-timing` | text | seconds in `Ran N tests in Xs` | timing is dimension E | low: the test count stays |
| `trailing-whitespace` | text | line-end spaces | no outcome carried | very low |
| `generated-at` | json | `generated_at`, `created_at`, `written_at` keys | write time, not content | low: only these keys |
| `fhir-meta-operational` | json | `meta.lastUpdated`, `meta.versionId` | assigned by the server at write | medium: a real extra update would bump the version; the resource body is still compared |
| `build-context-metadata` | tree | `.dockerignore` (exact root path) | Docker reads the context's `.dockerignore` and does not copy it into the image; no upstream step reads it | low: any other missing, extra or changed file still diverges; the raw difference stays in the result |

The local run applied `tmp-paths`, `unittest-timing`, `trailing-whitespace` and
`build-context-metadata`, with the counts recorded per side. `build-context-metadata` was added
because the run found a real binary difference (§9): it does not hide it.

## 7. Execution, isolation and determinism

- Reference: a fresh export per case, the reference interpreter, a minimal environment (`PATH`,
  `HOME` pointing at the export, `LANG`, `PYTHONHASHSEED=0`). The caller's cloud variables are not
  passed on (tested).
- Candidate: `pdrgcp/pipeline:0.3.0-local` (the GCP runtime image, local build, image id in the
  record), run as `docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges`.
  - Name: `pdreq-<run>-<case>`; label: `pdr.equivalence.run=<run>`.
  - Mounts: one run-owned directory on `data/`.
  - Environment: only `PYTHONHASHSEED=0`; no credentials.
- Blocked images are refused by the code: the generator, HAPI derived and upstream HAPI images.
- Cleanup removes only this run's containers (by label and name prefix) and its own work directory.
  The code has no prune, no image, volume or network removal, and no global cleanup (tested).
  - [M] After every run in this session: 0 containers left with the label, 0 work directories left.
- Every execution failure (timeout, image missing, docker error) becomes `infrastructure`, and the
  case becomes inconclusive.
- A missing tool in the candidate is a precondition. It is checked before the run, and the case
  becomes inconclusive without a comparison.
- Determinism:
  - Seeds: `PYTHONHASHSEED=0`; the checks carry their own fixed seeds.
  - Versions and the suite pin are recorded.
  - [M] Repeat control: a second full run (`eq0501run6`) gave the same state and the same result in
    34 of 34 cases, timings excluded (the same held for the earlier pairs run1/run2 and run3/run4). The adversarial and inventory files are byte-identical between
    runs.
- Dataset classes: original, regenerated, synthetic_fixture, retrospective, measured. This run's
  measured cases use **synthetic fixtures** committed upstream and the pinned suite. No Synthea or
  legacy data was generated.

## 8. Adversarial tests [S]

`tools/equivalence/adversarial.py`: 30 scenarios on synthetic fixtures, all reaching the expected
state, published as `adversarial-simulated.json`.

- Divergent:
  - missing, extra and duplicate record;
  - changed value;
  - type change (string to number);
  - required field null;
  - schema type change;
  - aggregate change;
  - FHIR reference retargeted;
  - deny becoming allow (flagged as widened);
  - dbt node pass to fail;
  - HTTP 200 to 403;
  - outcome line ok to FAIL;
  - exit code change with identical output;
  - extra file in the tree not hidden by the tree rule.
- Inconclusive:
  - truncated NDJSON (incomplete result);
  - corrupted artifact (digest);
  - wrong provenance;
  - wrong baseline (v3.9.0);
  - excessive normalization (rule naming `amount`);
  - false equivalence (logs without any outcome);
  - execution failure (container did not start);
  - undeclared tolerance.
- Equivalent (legitimate differences):
  - record order;
  - FHIR `meta.versionId` and `meta.lastUpdated`;
  - JSON key order and whitespace;
  - test timing and temporary paths;
  - dbt execution time;
  - report timestamp;
  - `.dockerignore` dropped by the image build.

## 9. Results of the local run

Run `eq0501run5`, 2026-12-14T00:07:47Z–00:08:05Z, local machine, not GCP. Harness commit `21966cc`.

| Case | Dim. | State | Evidence | Detail |
|---|---|---|---|---|
| A-CODE-TREE | A | equivalent | [M] | binary: **differs**, `.dockerignore` missing in the image (339 vs 340 files); after the declared tree rule: identical; image `.upstream-sha` = pin |
| A-DEPENDENCY-PINS | A | equivalent | [M] | 8 pinned packages identical; no transitive difference |
| C-REF-INTEGRITY | C | equivalent | [M] | 5 tests by name, both integrity reports byte-identical |
| C-REF-AUDIT | C | equivalent | [M] | 4 tests by name |
| C-REF-REGRESSION | C | equivalent | [M] | 5 tests by name |
| C-REF-HISTORY | C | equivalent | [M] | 7 tests by name |
| C-FHIR-SCALE-TEST | C | equivalent | [M] | 3 tests by name |
| C-EVIDENCE-SELFTEST | C | equivalent | [M] | outcome lines identical |
| C-VALIDATE-SELFTEST | C | equivalent | [M] | 8 of 8 checks, identical |
| C-NAMES-SELFTEST | C | equivalent | [M] | 8 of 8 checks, identical |
| C-SOF-CONFORMANCE | C | equivalent | [M] | summary text identical; `sof_conformance.json` byte-identical (same failures, experimental 3/11 on both sides) |
| D-QARCHIVE-SELFTEST | D | **inconclusive** | [M] | precondition: `git` is not in the runtime image (by design); not run there, no divergence claimed |
| A-SYN-RETRO | A | equivalent | [R] | 2026-12-11 evidence: pipeline-image layout vs generator image, 3 runs, 24 files, 609,078 records, multisets identical; **not a new run and not an upstream host comparison** |

Global: equivalent 12, divergent 0, inconclusive 1, not executed 8, blocked 11, not applicable 2.
The verdict is **inconclusive (NOT SHOWN EQUIVALENT)**. What the measured cases show is
"equivalent locally" for the offline checks listed, in dimensions A and C only.

Performance [M, dimension E, not a criterion]: the candidate's per-check times include container
start-up (0.45–2.65 s against 0.10–2.37 s on the reference). They are recorded and not compared.

## 10. Blocked and not executed

- Blocked (11):
  - HAPI block: INV-07, INV-10 to INV-15. HAPI publication, CARIN, PDex, Provider Access, P2P,
    CRD/DTR/PAS and SMART all need running FHIR servers. The validator also needs Java and an
    external terminology service.
  - Generator block: INV-06 (Synthea; only the retrospective case above exists).
  - S-02B / G-14: INV-01, Cloud SQL.
  - S-02B / PG-WAL-01: INV-21, slot recovery.
  - C1: INV-30, orchestration.
- Not executed (8), planned for the 0.5-02 local matrix:
  - CDC, DuckLake, dbt, Splink, view parity, incremental processing, dedup. These need a local
    Postgres campaign, and the FHIR-dependent ones need Synthea input, which is generator-gated.
  - Performance: values only, no GCP measurement.
- Not applicable (2): platform security (INV-16; no upstream counterpart) and X12 278 (INV-29).

## 11. 0.5-02 preliminary inventory (not done)

The columns asked by A-22 §11 are in `inventory.json` for each row: component, functionality,
reference artifact, candidate artifact, comparator, criterion, dependency, state, block. Summary:

| Row | Component | Comparator | State | Block / reason |
|---|---|---|---|---|
| INV-01 | PostgreSQL / wal2json | tables + multiset | blocked | S-02B / G-14 |
| INV-02 | CDC | json_semantic (reconcile) + tables | not executed | local Postgres campaign (0.5-02) |
| INV-03 | DuckDB / DuckLake | tables per layer | not executed | full inputs (Synthea generator-gated) |
| INV-04 | dbt | dbt_results + tables | not executed | bronze inputs |
| INV-05 | Splink | multiset + dbt_results | not executed | silver inputs |
| INV-06 | Synthea | multiset per file | blocked | generator block ([R] case kept) |
| INV-07 | HAPI | fhir_resources + api_checks | blocked | HAPI block |
| INV-08 | SQL on FHIR suite | json_semantic | measured: equivalent | — |
| INV-09 | view parity | dbt_results | not executed | lakehouse |
| INV-10 | CARIN BB | validation_summary + api_checks | blocked | HAPI; external terminology |
| INV-11 | PDex | validation_summary + api_checks | blocked | HAPI |
| INV-12 | Provider Access | api_checks + authorization | blocked | HAPI |
| INV-13 | Payer-to-Payer | api_checks + fhir_resources | blocked | HAPI |
| INV-14 | CRD / DTR / PAS | api_checks + fhir_resources + validation | blocked | HAPI |
| INV-15 | SMART | authorization + api_checks | blocked | HAPI |
| INV-16 | platform security | — | not applicable | GCP control, no counterpart |
| INV-17 | validation self-test | logs_outcomes | measured: equivalent | — |
| INV-18 | reference integrity (4 suites) | logs_outcomes + json_semantic | measured: equivalent | — |
| INV-19 | incremental processing | dbt_results + tables | not executed | local Postgres + lakehouse |
| INV-20 | deduplication | dbt_results + multiset | not executed | silver |
| INV-21 | slot recovery | json_semantic | blocked | S-02B / PG-WAL-01 |
| INV-22 | idempotence (archive) | logs_outcomes | measured: inconclusive | `git` absent in runtime image |
| INV-23 | evidence packages | logs_outcomes | measured: equivalent | — |
| INV-24 | public names | logs_outcomes | measured: equivalent | — |
| INV-25 | FHIR scale tooling | logs_outcomes | measured: equivalent | — |
| INV-26 | code identity | tree listing | measured: equivalent (binary differs, §9) | — |
| INV-27 | dependencies | aggregates | measured: equivalent | — |
| INV-28 | performance | none (values) | not executed | dimension E |
| INV-29 | X12 278 | none | not applicable | not implemented upstream |
| INV-30 | orchestration | step results | blocked | C1 |

## 12. EEF integration

- The run record becomes a `pdr.cec/1.0` document: `collection_mode` live,
  classification `partial`, provider `local`.
  - One CEC test per case, mapped by `states.cec_pair`.
  - Costs: `billed_gross` not applicable (no cloud resource).
  - Cleanup residuals: `containers_left` = 0.
- The kit report is generated by `tools/eef/eef.py write_report` with the GCP pack. Every file is
  written through EEF-20 `EvidenceSanitizer.persist()` and published through A-21
  `safe_publish.publish` (private staging, full verification, report manifest check, all or nothing).
- Kit 1.0.0 and adapter 1.0.1 are unchanged: no diff under `eef/` or `dist/`.

## 13. Limitations and risks

- Local run on one developer machine: no evidence of GCP behaviour.
- Only checks that run offline without Postgres, HAPI, Java or network were measured. They test
  upstream code paths with fixtures, not the data pipeline.
- The reference ran in a local Python 3.12.15 venv; the candidate image has 3.12.16. Upstream pins
  only 3.12, so the patch versions differ.
- The acceptance in doc 04 says "in free CI". CI runs the unit, adversarial and published-evidence
  tests. The full harness run needs the local image and the reference venv; an opt-in integration
  test runs it when the four `PDR_EQ_*` variables are set.
- Retrospective Synthea evidence compares two GCP image layouts, not an upstream host run.
- `fhir-meta-operational` carries a medium masking risk. No measured case used it in this run.
- The candidate image is the local build of 0.3.0. Any later image needs a new run.

## 14. FinOps and effort

- No cloud call, no resource, no cost in A-22.
- Preserved, unchanged:
  - USD 50 global (cumulative);
  - USD 2.67 authorized envelopes;
  - S-02B proposed USD 0.50;
  - USD 10 reserve not authorized;
  - BRL 0.001592 manual observation for 2026-12-12, preliminary;
  - earlier costs pending (reading not before 2026-12-15T23:13Z).
- Observed effort [M], agent wall-clock from local timestamps (branch, files and commits):
  - branch created 2026-12-13T23:34:19Z;
  - harness commit 23:51:38Z;
  - first published run 2026-12-14T00:00:19Z; draft PR #11 after that;
  - review fix and final published run 00:08:05Z.
  - Each harness run: 15–27 s.
  - Owner time is not measured here.

## 15. How to run

```
python3 tools/equivalence/run.py --reference-copy <read-only clone of v3.10.0> \
  --reference-python <venv python with upstream requirements, 3.12> \
  --candidate-image pdrgcp/pipeline:0.3.0-local --sof-suite <suite at 0821b673> \
  --work <private dir outside the repository> --out docs/evidence/equivalence-0.5-01
```

Set `SOURCE_DATE_EPOCH` to the commit time for a reproducible report timestamp. Tests:
`python3 -m unittest tests.test_equivalence_harness`.
