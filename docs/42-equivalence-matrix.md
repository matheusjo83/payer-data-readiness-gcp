# 42. Functional equivalence matrix 0.5-02 (local, offline)

Status: A-23 (2026-12-14), offline. This doc records the 0.5-02 local equivalence campaign
(blocks A, B and C), the 30-row matrix and its limits. It extends doc 41 (harness 0.5-01) and
fills doc 08 §4 at local level. Nothing here ran on GCP: **a local result proves nothing about
Cloud SQL, Cloud Storage, Cloud Run or Workflows.**

Evidence: `docs/evidence/equivalence-0.5-02/` (published through EEF-20 `persist()` and
`safe_publish`; manifest in `report/MANIFEST.json`). Code: `tools/equivalence/` (`reference_env.py`,
`reference.Dockerfile`, `reference-requirements.lock`, `pipeline.py`, `extract.py`, `matrix.py`,
`matrix_spec.json`, `adversarial_cdc.py`; row rules in `normalize.py`).

Labels: [M] measured, [E] estimate, [H] hypothesis, [P] pending, [I] inspection.

## 1. Baseline and preflight

- Upstream v3.10.0 `659ffa0de138ac3d9293a1387317a6646c96acaa` (tag object `c1abc16`), from a
  read-only shallow clone outside the active repositories; `git archive` digest `25855e9f…`,
  340 files [M]. The clone is never written: each run uses a fresh export.
- Preflight 2026-12-14T00:20:44Z [M]: main `e1231dc`, clean tree, 1 worktree, 0 open PRs, ruleset
  `protect-main` active (python, terraform, checkov, images; no bypass), v0.4.0 Latest, EEF kit
  1.0.0 and adapter 1.0.1 intact, 869 tests.

## 2. Block A: reproducible reference environment

`python3 tools/equivalence/reference_env.py all [--python <3.12 interpreter>]` rebuilds everything
under a root outside the repository (`--root`, else `$PDR_EQ_ROOT`, else
`$XDG_CACHE_HOME/pdr-equivalence`, default `~/.cache/pdr-equivalence`); `verify` re-checks it. No
scratchpad or agent-specific path is needed.

| Step | What | Verified against |
|---|---|---|
| upstream | `git clone --depth 1 --branch v3.10.0`, then `chmod a-w` | HEAD, tag object, archive digest, file count |
| suite | SQL on FHIR suite `FHIR/sql-on-fhir.js@0821b673` (tarball) | tree digest `7fe3a3e7…`, 22 files |
| image | `pdreq-reference:v3.10.0` from `reference.Dockerfile`: `python:3.12-slim` at the digest pinned in `upstream.lock` (`5b5fe805…`), `pip install --require-hashes --no-deps` from `reference-requirements.lock` (68 packages, SHA-256 each), user 10001 | Python 3.12.16; `pip freeze` equals the lock |
| extensions | DuckDB 1.5.6 `ducklake` and `postgres_scanner`, installed once with network into the root, then mounted read-only | SHA-256 of both files |
| venv (control) | host venv from the same lock (`--require-hashes`) | 68 packages |

Measured [M]: a full rebuild from an empty root took 93 s; a re-run 1 s (idempotent).

**Python patch version.** The reference image and the candidate image both run **Python 3.12.16**
(the same patch). The host venv (3.12.15, pyenv has no 3.12.16) is kept as an **additional
control**: the harness ran once with it (`eqh0502ctl`) and produced the same case states as the
image reference.

Limitations: the lock was derived from the candidate image's `pip freeze`, which equals upstream's
`requirements.txt` pins plus their transitive closure; one package
(`dbt_core_experimental_parser 2.0.15`) is an sdist whose build-isolation dependencies are not
hash-checked. Building needs network (PyPI, Docker Hub, GitHub, DuckDB extension host); runs do
not.

### 2.1 Harness changes (0.5-01 → 0.5-02)

- `run.py` runs the reference side in the reference image by default (same container isolation as
  the candidate: `--network none`, `--cap-drop ALL`, `no-new-privileges`, run label);
  `--reference-python` selects the host venv control. Defaults come from the root.
- Preconditions (e.g. `git`) are probed on **both** sides: a tool missing on either side makes the
  case inconclusive instead of comparing two identical failures as equal.
- `Docker.release()` makes files written by the image's uid 10001 removable (chmod in a
  run-labelled container, no network, only the run directory mounted).

### 2.2 CI strategy for the integration tests (evaluation; nothing added or run)

| Option | Fit | Notes |
|---|---|---|
| A. opt-in tests (implemented) | local, explicit | `PDR_EQ_INTEGRATION=1` (harness, ~45 s), `PDR_EQ_PIPELINE=1` (campaign round, ~4 min); skipped otherwise; no CI change |
| **B. manual `workflow_dispatch` workflow (recommended next)** | reproducible on a hosted runner | `permissions: contents: read`, no secrets, not a required check; runs `reference_env.py all`, builds the pipeline image, then the opt-in tests; needs network for the build only |
| C. isolated job in the existing CI | rejected | adds minutes and network fetches to every PR; a flaky external fetch would block merges if made required |

Option B needs its own authorization to add and to run (workflow runs are gated; doc 05). It is
**not** created by A-23.

## 3. Block B and C: local campaign

`python3 tools/equivalence/pipeline.py --run-id <id> --work <dir>` runs both sides with the same
upstream steps, order, seeds and parameters, each against its own databases on its own internal
Docker network (no egress):

| Side | Runtime | Databases |
|---|---|---|
| reference | `pdreq-reference:v3.10.0` + fresh export of 659ffa0 | legacy Postgres 16.16 + wal2json 2.7 (`pdrgcp/legacy-db:0.3.0-local`, built from upstream `legacy_db/Dockerfile`), DuckLake catalog `postgres:16` at the `upstream.lock` digest |
| candidate | `pdrgcp/pipeline:0.3.0-local` (its own `/opt/upstream`, identity by INV-26) | same images, separate containers |

Steps (upstream scripts and Makefile commands, unchanged): seed → PBM feed → **extract seed** →
CDC snapshot → PBM load → dbt build `--exclude source:fhir+ source:terminology+` → **extract
initial** → change batch (`simulate_changes.py --events 300 --duration 0 --seed 42 --as-of
2026-09-28`) → CDC sync → incremental dbt (`-s path:models/staging/legacy/current
assert_cdc_current_state_matches_full`, as `make cdc-check`) → `cdc_reconcile.py` → **extract
synced** → second CDC sync with no change (replay) → **extract replayed** → `change_batch_test.py`.

**Local adaptations** (declared): databases reached by container name instead of
`localhost:5433/5434`; DuckDB extensions mounted instead of downloaded at run time; FHIR (Synthea)
and terminology loads not run and their dbt branches excluded (generator gate; terminology needs
external downloads); `--duration 0` (no pauses between events, as upstream's own fast mode).

**Dataset** [M]: regenerated on each side by upstream's generators (§6 class A for legacy/PBM data,
not Synthea): 5 094 member rows (94 duplicates), 300 providers, 25 000 claims, 62 795 claim lines
(312 orphans), 3 000 prior authorizations; PBM feed 3 269 cardholders; change batch 300 events →
667 changes applied. The seed extract is **byte-identical** across sides and rounds
(`f9f079f6…`).

### 3.1 Extraction and comparison

`extract.py` runs inside each side's container with that side's interpreter and writes every table
(legacy schema; lakehouse `bronze`, `silver`, `gold`, `main`, tables and views) as JSON lines: a
header with columns, types, nullability, primary key and row count, then rows sorted canonically.
Values are typed losslessly (`{"float": repr}`, `{"decimal": "10.50"}`, `{"date": …}`, big ints as
strings); an export shorter than its header is **inconclusive** (incomplete artifact).

`matrix.py` compares each table with the existing `tables` comparator (schema, types, nullability,
multiset `EXCEPT ALL` both ways, duplicates; keys for legacy tables), reports with `json_semantic`,
dbt results with `dbt_results`, logs with `logs_outcomes`. No new comparator was needed.

### 3.2 Row normalization rules (new, declared, tested)

The 7 rules of doc 41 are kept. Three rules of scope `rows` were added, each with its reason,
risk and tests; none touches a protected business field:

| Rule | Removes / maps | Why | Risk and control |
|---|---|---|---|
| `load-operational-columns` | `_loaded_at`, `_run_id`, `_commit_ts` | wall-clock load time, random run id (uuid4), source commit time | low: `_op`, `_seq` and every source column are compared |
| `lsn-ordinal` | `_lsn`, `_snapshot_lsn` → rank among all LSN values of the side | absolute WAL positions of each side's own instance | low: one global ranking keeps order and equality; a missing, extra or reordered event changes ranks (ADV-CDC-13) |
| `operational-tables` | `bronze._load_log`, `_cdc_state`, `_cdc_slot_status`, `gold.cdc_latency`, `cdc_slot_lag`, `load_reliability` → schema + row count | rows are timings, WAL bytes, positions, latency (dimensions D/E) | medium: a wrong value inside them is not seen; they hold no business data |

Nothing that affects ordering, deduplication or final state is normalized. Applied counts per
table are published (`per_table[].normalization`).

**`fhir-meta-operational` review (not used in 0.5-02; no HAPI run).** Before real use: (1)
upstream's own `fhir/publish_check.py:40` also ignores `meta.source`, which the rule keeps, so HAPI
outputs would give false divergences (never false equivalence); (2) the paths reach only the top
level, not `entry[].resource.meta` or `contained[].meta`; (3) upstream's gateway uses `versionId`
(cache) and `lastUpdated` (`_since`), so the rule may normalize resource content but must never be
applied to which resources a search returns. Any change needs its own justification and tests.

## 4. Results

### 4.1 Cases per round (unit: case) [M]

Two independent rounds (`eqm0502r1` 00:44:25–00:48:32Z, `eqm0502r2` 00:48:35–00:52:09Z), each from
empty databases and a fresh export:

| Case | Dim. | Row | Scope | Round 1 | Round 2 |
|---|---|---|---|---|---|
| C-PIPELINE-STEPS | C | INV-03 | 15 steps × 2 sides, exit codes | equivalent | equivalent |
| B-PG-SEED | A | INV-01 | 10 legacy tables, 101 326 rows, by key | equivalent | equivalent |
| B-SOURCE-FINAL | A | INV-01/19 | 10 legacy tables after the batch, 101 580 rows | equivalent | equivalent |
| B-CDC-SNAPSHOT | A | INV-02 | 10 bronze change tables after the snapshot | equivalent | equivalent |
| B-CDC-EVENTS | A | INV-02 | 10 change tables, 101 993 events (S/I/U/D, sequence, LSN order) | equivalent | equivalent |
| B-CDC-CURRENT | A | INV-02 | 10 `silver.cdc_current__*` tables | equivalent | equivalent |
| B-CDC-RECONCILE | C | INV-02 | `cdc_reconcile.json`, 0 differences on both sides | equivalent | equivalent |
| B-CDC-REPLAY | D | INV-02 | replay changes no bronze table on either side; replayed state equal across sides | equivalent | equivalent |
| B-INCREMENTAL-DBT | C | INV-19 | 53 nodes | equivalent | equivalent |
| B-CHANGE-BATCH-TEST | C | INV-19 | 5/5 checks | equivalent | equivalent |
| C-BRONZE-PBM | A | INV-03 | 4 tables | equivalent | equivalent |
| C-LAKEHOUSE-STATE | A | INV-03 | 87 lakehouse tables/views, 761 377 rows | equivalent | equivalent |
| C-DBT-RESULTS | C | INV-04/20 | 358 nodes (352 pass/success, 6 warn by design) | equivalent | equivalent |
| C-DBT-MODELS | A | INV-04 | 24 staging/mart tables, 343 750 rows | equivalent | equivalent |
| C-SPLINK | A | INV-05 | 13 identity tables (Splink 5.0.0, deterministic) | equivalent | equivalent |
| C-DEDUP | A | INV-20 | 4 tables incl. source duplicates | equivalent | equivalent |
| C-VIEWS-LEGACY | B | INV-09 | 5 `gold.vd_legacy__*` views | equivalent | equivalent |
| B-FHIR-LEGACY | B | INV-07 | 5 legacy-derived `gold.fhir_*` tables | equivalent | equivalent |
| B-PROVIDER-ACCESS-DATA | B | INV-12 | 5 provider access / P2P marts | equivalent | equivalent |

**Weak points, stated:** 11 lakehouse tables are empty on both sides (e.g. `quality_*`,
`pa_doc`, `mbr_p2p_rvk` paths: upstream's generator writes no rows there by default); equality of
empty tables is weak evidence and they are listed per case (`tables_empty_on_both_sides`).

### 4.2 Harness cases (doc 41) with the reference image [M]

`eqh0502r3` and `eqh0502r4` (Python 3.12.16 both sides): 12 equivalent, 1 inconclusive
(D-QARCHIVE-SELFTEST: `git` is in neither image), identical case results across the two runs. The
control `eqh0502ctl` (host venv 3.12.15) gives the same states.

### 4.3 Repetition (A-23 §10) [M]

- Same side, round 1 vs round 2: 0 differing tables in every phase (seed 10, initial 97, synced 97,
  replayed 87 tables) on both sides; reconcile and dbt results equal.
- Artifact hashes per side and round are in `run-record-round*.json` (`run.artifacts`); raw
  lakehouse extracts and dbt result files differ in bytes between rounds (load times, run ids,
  LSN, timings), as expected, and are equal after the declared rules.
- Elapsed [M] (not a benchmark): rounds 248 s and 217 s wall-clock; summed step time 109/114 s
  (round 1, reference/candidate) and 98/104 s (round 2); harness runs 29 s each; comparison and
  publication 345 s.
- **Runs kept on record but not used** (no selective retry): `eqmcancel1` (cancellation test, §7); `eqmdev1` (development run of the
  campaign runner, same code, before the measured rounds); `eqh0502r1` and `eqh0502r2` (harness
  infrastructure failure: files of uid 10001 could not be removed; fixed by §2.1 release; no
  comparison result came from them). Listed in `repetition.json`.

### 4.4 Adversarial controls (A-23 §9) [S]

`adversarial_cdc.py`, 14 scenarios through the same comparison code, all as expected: missing
event, duplicate event, value change, delete not applied, wrong update, divergent incremental dbt
result, wrong aggregate, extra record, schema divergence, event order change → **divergent**;
other instance (absolute LSNs, clocks, run id, row order) and timing-only operational table →
**equivalent** (legitimate); incomplete artifact, infrastructure failure → **inconclusive**. The
0.5-01 adversarial set (doc 41 §8) is unchanged. Evidence class: simulated.

## 5. Matrix (30 rows; unit: row)

`matrix_spec.json` holds the 18 fields per row (id, component, functionality, dimension,
baseline, candidate, execution environment, dataset, reference artifact, candidate artifact,
comparator, criterion, state, evidence, provenance, limitation, dependency, unblocking gate) and
the subresults by scope. A row is equivalent only if every subresult is equivalent or not
applicable; a blocked cloud subresult keeps the row blocked.

| Row | Component | State | Local | Other subresults | Evidence |
|---|---|---|---|---|---|
| INV-01 | PostgreSQL / wal2json | blocked | equivalent | cloud blocked (S-02B / G-14) | measured |
| INV-02 | CDC | blocked | equivalent | cloud blocked (S-02B / G-14) | measured |
| INV-03 | DuckDB / DuckLake | blocked | equivalent | cloud blocked (G-14) | measured |
| INV-04 | dbt | blocked | equivalent | FHIR/terminology branch blocked; cloud blocked | measured |
| INV-05 | Splink | blocked | equivalent | cloud blocked (G-14) | measured |
| INV-06 | Synthea | blocked | — | generation blocked; pre-generated dataset blocked (provenance); retrospective equivalent | retrospective |
| INV-07 | HAPI FHIR | blocked | equivalent (gold resource rows) | publication blocked (HAPI) | measured |
| INV-08 | SQL on FHIR | **equivalent** | equivalent | cloud not applicable | measured |
| INV-09 | SoF views parity | blocked | equivalent (legacy views) | parity test blocked (FHIR source) | measured |
| INV-10 | CARIN BB | blocked | blocked | cloud blocked | none |
| INV-11 | PDex | blocked | blocked | cloud blocked | none |
| INV-12 | Provider Access | blocked | equivalent (marts) | API blocked (HAPI) | measured |
| INV-13 | Payer-to-Payer | blocked | blocked | cloud blocked | none |
| INV-14 | CRD/DTR/PAS | blocked | blocked | cloud blocked | none |
| INV-15 | SMART on FHIR | blocked | blocked | cloud blocked | none |
| INV-16 | Security (platform) | not applicable | — | platform difference | none |
| INV-17 | FHIR validation (offline) | **equivalent** | equivalent | cloud not applicable | measured |
| INV-18 | Reference integrity | **equivalent** | equivalent | cloud not applicable | measured |
| INV-19 | Incremental processing | blocked | equivalent | cloud blocked (S-02B / G-14) | measured |
| INV-20 | Deduplication | blocked | equivalent | cloud blocked (G-14) | measured |
| INV-21 | Recovery (slot drill) | blocked | not executed (outside A-23 rows) | cloud blocked (S-02B / PG-WAL-01) | none |
| INV-22 | Idempotence | inconclusive | inconclusive (no `git` in either image) | GCP claims not applicable | measured |
| INV-23 | Evidence packages | **equivalent** | equivalent | cloud not applicable | measured |
| INV-24 | Public names | **equivalent** | equivalent | cloud not applicable | measured |
| INV-25 | FHIR scale tooling | **equivalent** | equivalent | cloud not applicable | measured |
| INV-26 | Code identity | **equivalent** | equivalent | cloud not applicable | measured |
| INV-27 | Dependencies | **equivalent** | equivalent | cloud not applicable | measured |
| INV-28 | Performance | not executed | not executed (durations are not a benchmark) | — | none |
| INV-29 | X12 278 | not applicable | — | not implemented upstream | none |
| INV-30 | Orchestration | blocked | — | cloud blocked (C1) | none |

Rows by state: equivalent 8, blocked 18, inconclusive 1, not executed 1, not applicable 2.
"Equivalent" means **equivalent locally** (doc 08 §1); "cloud not applicable" is used only for pure
code checks inside the image, where no cloud service takes part in the function.

### 5.1 Coverage before and after (unit: row)

| | 0.5-01 | 0.5-02 |
|---|---|---|
| rows with a measured local result | 9 (+ INV-06 retrospective) | 19 (+ INV-06 retrospective) |
| rows equivalent | 0 matrix rows (doc 08 was all PENDING VALIDATION) | 8 (locally) |
| rows not executed | 8 | 1 (INV-28) |
| rows blocked | 11 | 18 (cloud subresults now explicit) |

### 5.2 Global verdict

**Inconclusive (NOT SHOWN EQUIVALENT).** No divergence was found in any measured case. Global
equivalence is not declared: 18 rows are blocked (HAPI, generator, Cloud SQL, GCS, Cloud Run, C1
gates), one is inconclusive and one not executed.

## 6. Synthea reuse (A-23 §6)

- A (generation): **blocked**, the generator image carries 17 Critical; not run.
- B (processing of a pre-generated dataset): **blocked**, because no Synthea dataset with known
  origin, integrity record, versions and seeds exists in this project's resources (Docker volumes
  and working directories were inspected). The owner's original checkout was **not read**.
- C (full pipeline): not possible without A or B.
- The legacy and PBM data of block B/C come from upstream's own seeded generators run identically
  on both sides (regenerated, not reused).

## 7. Isolation and cleanup (A-23 §7) [M]

Containers `pdrm-<run>-<side>-<step>` and networks `pdrm-<run>-<side>` (internal), label
`pdr.equivalence.run=<run>`; harness containers `pdreq-<run>-<case>`. Blocked images (generator,
HAPI) are refused before any `docker run`; the databases use class `upstream_reference` images
(local reproduction only, doc 27). Cleanup in `finally` (also on SIGTERM) removes only the run's
containers (with anonymous volumes) and networks. Inventory of both measured rounds: 14 containers,
7 networks, 34 volumes before and after; nothing added or left. Cancellation [M]: run
`eqmcancel1` received SIGTERM during `dbt_full`; the signal was recorded and its 9 containers and
network were removed, nothing left. No `prune`, no global cleanup, no cloud credentials.

## 8. EEF

`pdr.equivalence/1.0` per round, `pdr.cec/1.0` for the matrix (provider `local`, billed cost not
applicable), `persist()` and `safe_publish` with a report and manifest. The kit is unchanged
(no EEF-18, no kit 1.1.0). Known: the sanitizer redacts the CEC field `experiment.authorization`
(the name collides with the HTTP header), as in 0.5-01; the authorization is A-23.

## 9. FinOps [M]

Cloud cost of A-23: **USD 0.00** [M] (no cloud call, no resource, no billing query). Preserved:
USD 50 cumulative ceiling; USD 2.67 authorized envelopes; S-02B proposed USD 0.50; USD 10 reserve
not authorized; BRL 0.001592 preliminary; earlier costs pending reconciliation after
2026-12-15T23:13Z.

## 10. Limitations and risks

- Local only; the local Postgres is the CDC source shape, not Cloud SQL; DuckLake on a local
  directory is not GCS.
- **Finding [I]:** upstream `lakehouse.connect` runs `INSTALL ducklake`/`postgres` at run time;
  neither image ships the extensions. With no NAT (ADR 0006) the GCP runtime could not download
  them; they must be packaged in the image (not implemented; needs its own decision).
- FHIR and terminology branches of dbt were not built; HAPI, validator and API rows hold no
  measurement.
- One dataset size and one change batch; the Splink results depend on upstream's fixed seed and
  `threads=1`.
- Equivalence of measured dimensions never implies another dimension or the whole system.

## 11. How to run

```
python3 tools/equivalence/reference_env.py all --python <python3.12>   # once; verify: reference_env.py verify
python3 tools/equivalence/run.py --work <dir> --out <dir> --run-id <id>  # harness (reference image)
python3 tools/equivalence/pipeline.py --run-id <id> --work <dir>         # one campaign round
python3 tools/equivalence/matrix.py --rounds <r1> <r2> --harness <rec1> <rec2> [--control <rec>] \
    --out docs/evidence/equivalence-0.5-02 --staging <dir> [--failed RUN=reason ...]
PDR_EQ_INTEGRATION=1 python3 -m unittest tests.test_equivalence_harness.Integration
PDR_EQ_PIPELINE=1 python3 -m unittest tests.test_equivalence_matrix.PipelineIntegration
```
