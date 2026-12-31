# 104. Resumption analysis: state, six P0 gaps, critical path and completion criteria

Status: **done**, PR #83 merged as `2684cdd`, documentation only. Authorized by the owner on 2026-12-30 (doc 05, "Resumption, PR 1 and PR 2"), from `main` `fac7079`.
It consolidates the 13 reports and the two matrices of a private, read-only analysis of 2026-12-30. No code, policy, anchor, verifier, workflow, recipe or grant changes here. **R1 stays blocked.**

Labels: [M] measured or read; [E] estimate; [H] hypothesis; [I] inference. Also: **[D]** public documentation, read but not tested by us; **[P]** pending.
The private reports also used [H] for "from the repository's own records". Here those facts carry [M] and a link to the record, so [H] always means hypothesis.

Machine-readable: [gaps.csv](evidence/resumption-2026-12-30/gaps.csv) (25 gaps, 6 of them P0) and [backlog.csv](evidence/resumption-2026-12-30/backlog.csv) (25 activities).

**Provisional reference.** Contract 3.4.0 and commit `f930b4f796384194687e8f7a868febdd5a7e591a` of the original project were read only as a reference. They belong to a draft pull request, are **not an
approved baseline**, and are not pinned here. The baseline stays v3.10.0 (`upstream.lock`). On 2026-12-30 at 22:12Z there was no v3.11.0 tag [M]. Everything marked "provisional" must be read again at the final commit.

## 1. Main result

**The present gate would approve R1 with an exploited flaw inside it** [M, offline test].

- R1's inventory comes from its recipe (`candidates/duckdb-d/gen_inventory.py`). It names DuckDB and the vcpkg ports, and **omits the libraries embedded in DuckDB**, such as Brotli.
- SG1 accepts the declared inventory. It does not compare it with the bytes, and does not ask whether the scanner has data for each component.

| Synthetic case, `SG1.check`, verifier 1.16.0 | Result |
|---|---|
| A. The recipe's components, scanner without findings | **`pass`**, no reason given, coverage shown as 6 of 6 |
| B. The same, with Brotli 1.1.0 listed and CVE-2026-111497 matched | `block`: `critical_present`, `kev_present` |

Case A is realistic: in a stored scan of 2026-12-24 (Grype 0.122.1) that CVE appears only on the component `brotli`, never on `duckdb` or `pyarrow` [M].

**Limits of the test:** the inventory's versions and the scans are synthetic, and R1 was never built. It proves the rule, not the result of a real run.
**Effect today:** none in operation. Approvals are disabled, there are no grants, and R1 is suspended. But that suspension rests on a decision by the owner, **not on the gate**.

## 2. The six P0 gaps

| ID | Gap | Label | Depends on | Closed when |
|---|---|---|---|---|
| **L01** | The declared inventory is not compared with the bytes; an embedded exploited component would pass | [M] | nothing external: PR 2 | case A of §1 is refused; a component present in the bytes and omitted, renamed or embedded is refused; an incomplete or inconsistent inventory is refused |
| **L02** | Scanner coverage measures what was submitted, not whether the scanner has data for each product | [M] | L01, same PR | each relevant component has evidence of coverage; **no data is a refusal, never "no vulnerability"** |
| **L03** | The pipeline image's package set has duckdb 1.5.6 and pyarrow 25.0.1, both with the Brotli decoder in their bytes [M]; the scan of 2026-12-11 showed 0 Critical. The image itself was not opened [I] | [M] + [I] | v3.11.0, L01, L02, L04, L05 | the new image passes the corrected gate with 0 exploited and 0 Critical, by digest |
| **L04** | The original's acceptance of the official PyArrow wheel requires a run without network and without credentials. The GCP pipeline has both | [I], provisional | shared decision with the original and AWS projects | a PyArrow valid for a networked context, with equal results in DuckDB, dbt and Splink |
| **L05** | The original's rebuilt DuckDB has no `httpfs`, so it does not reach GCS | [M], provisional | v3.11.0, L01, owner's decision | a variant with corrected `httpfs`, curl and OpenSSL, or gcsfuse, passes the gate and reads and writes in the GCS campaign |
| **L06** | If the reply to a COMMIT is lost, DuckLake deletes files that the catalog has confirmed, and the table becomes unreadable | [M] by the original, on local disk with DuckDB 2.0.1 and 1.5.6; **GCS not tested** [P] | nothing external for the local part | the state is detected through a new connection; no blind retry; recovery shown locally, then in the campaign with GCS and Cloud SQL |

**L03 today:** the image was never published or deployed, so no active exposure is known. Its "0 Critical" ([doc 27](27-images-security.md)) must not be quoted as absence of Critical flaws.

**L06:** the upstream issue (DuckLake 1985) was closed on 2026-12-24 with a correction on its main branch [D]. It was not found in the 15 latest commits of the 2.0 branch that were read.

## 3. Dependencies and critical path

```
v3.11.0 approved -> PR 7 pin -> networked DuckDB and PyArrow -> PR 8 images -> build window -> S-01B -> C1
PR 1 (this) -> PR 2 gate ----------------------------------------^
PR 1 -> PR 5 -> reconcile costs + watcher decision + G-14 -> S-02B      (outside the critical path)
```

| PR | Content | Needs | State |
|---|---|---|---|
| **1** | this consolidation | – | this PR |
| **2** | gate: L01, L02, exploited flaws by CVE, sanitized list of findings also when SG1 passes | review and merge of PR 1 | **authorized**, not started |
| 3 | CI: split the tests | impact measured in PR 2 | done (doc 106) |
| 4 | local failure bench, COMMIT reconciliation, `gs://` adapter | local Docker | in part (doc 107): rules and bench on a model; the real engine and `gs://` are not done |
| 5 | S-02B package updated | – | done (doc 108); driver rehearsed offline (doc 110), its live adapter is missing; the campaign is not authorized |
| 6 | EEF extension | – | done (doc 109) |
| 7 | pin of v3.11.0, ADR replacing 0018 | the release | waits |
| 8 | pipeline image, DuckDB with GCS, PyArrow | 2, 7, shared decision | waits |
| 9 | equivalence and benchmark repeated | 8 | waits |
| 10 | final contract, GCP context | 2, 7 | waits |
| 11 | isolated generator, HAPI | 7 | waits |

"Proposed" and "waits" mean **not authorized**. No candidate advances before PR 2.

**Stop rules:** PR 2 does not refuse the omitted Brotli: nothing advances. v3.11.0 changes versions or contract: §5 and §6 are redone before PR 7. Any exploited flaw present: stop, no exception.

**Remaining effort** [E]: 6 h 40 min to 10 h 30 min of agent time for the activities that could be estimated. It leaves out the owner's time, CI, builds, campaign windows, and activities D3, F3 and F4 [P].

## 4. State on 2026-12-30

| Item | Value |
|---|---|
| `main` | `fac7079` (PR #82), 82 pull requests, none open before this one [M] |
| Latest release | v0.4.0 (and eef-kit-v1.0.0) [M] |
| Gate | policy 1.5.11, anchor 23, verifier 1.16.0, approvals off, no grants [M] |
| Probe v4 | passed on 2026-12-24 (doc 103); its official records **expired on 2026-12-30T14:16Z** and are not reusable [M] |
| Progress | 44.8 of 100, by the rules of doc 82 §8 |
| Reusable with a new baseline | about 90% of what is done, 40.4 of 44.8 points [E, judgement]. It is not progress of the project |

**Campaigns, still open** (doc 33): C03 **failed** (the user created by the administrative API could create roles), C12 was only partly measured (**revocation time not measured**), C13 was **not verified**. Only S-02B closes them.
GCS with the PostgreSQL catalog was never tested. The costs of G-08, S-01 and S-02 are **pending, not zero**. The watcher still depends on a workstation.
V2.3 stays not passed, with the risk accepted by the owner.

## 5. Inventory and security

Method: static reading of the installed packages of the local equivalence cache (the lock of 68 packages), without importing or running them. **It is not the GCP image** [I for the image].

| Package | Embedded, seen in the bytes [M] |
|---|---|
| duckdb 1.5.6 | Brotli, cpp-httplib, Mbed TLS, lz4, zstd, miniz, fmt, yyjson and others, **with no version text**. Versions come from the source (doc 82) |
| pyarrow 25.0.1 | Brotli, curl 8.20.0, OpenSSL 3.6.2, gRPC, protobuf, the AWS, Azure and Google Cloud C++ SDKs, and others |
| cryptography 50.0.2; psycopg-binary 3.3.6 | OpenSSL 4.0.3; OpenSSL 3.5.8 and libpq |
| dbt-core 1.12.5, Splink 5.0.0 | minified JavaScript and three JARs, in no GCP inventory. The original reports three Critical there; the pins are the same, so they probably apply [I] |

Other findings: the pipeline recipe installs Python packages without hashes [M]; DuckDB extensions are installed at run time, which fails in a closed network and brings native code without our own digest [M].
A mark not found **does not prove absence**: BoringSSL is not in the list of marks used.

**Coverage of the checks today:** present: SBOM bound to the target by digest, provenance of inputs, scanner pinned by digest, database of at most 24 h, expiry, blocking of Critical, exploited and unknown severity **for what is listed**.
**Missing:** observed content, reconciliation, coverage per product, web files. Partial: exploited flaws depend on the scanner's match; copies without a version block only if they are listed.

**Negative controls for the gate:** embedded library absent from the inventory; full inventory with no scanner data; a canary with a known CVE; exploited CVE present without a match; copy without version; vulnerable JavaScript in a wheel; JAR in a wheel;
wrong supplier in the CPE; base older than the corrected one; decision from another context; extension loaded from a file not inventoried; two copies of OpenSSL in one artifact.

**Public sources, 2026-12-30** [D]: KEV 2026.12.30 has no new entry for our components since 23 December, by name search. NVD lists Brotli before 1.2.1, DuckDB up to 2.0.0, and Arrow up to 26.0.0 plus the **development** version 27.0.0, not the published 27.0.0.
RustSec, Apache and OSV per component were not read. No scanner was run.

## 6. Contract 3.4.0 (provisional) and rule B

Of 16 elements compared, GCP is high in 8, partial in 4, low in 2, and lacks 2: independent reconciliation of the inventory and validation of the scanner's coverage (L01, L02). **It is not a percentage of conformity and not an approval** [I].
A decision in that contract holds for one context, one architecture and one digest, so none of the original's decisions passes to GCP.

**Rule B ([ADR 0020](adr/0020-evidence-for-version-matches.md)): implementation suspended** by the owner on 2026-12-30.

- **Rule A is unchanged:** every match of a Critical or exploited vulnerability blocks.
- The concept accepted in D9 is kept as a record. Nothing implements it, and PR 2 does not.
- Reason: two systems of exceptions would coexist. The alternative is the final contract's decisions per context, to be assessed at the final commit. Resuming or withdrawing the ADR is a decision of the owner.

**Alternatives for the networked packages:** (A) own reduced PyArrow without Flight, S3, GCS and Azure, recommended as a shared decision; (B) acquisition, computation without network, and publication in separate steps;
(C) PyArrow removed, refused because it changes upstream work; (D) gcsfuse for DuckDB, to be compared in the campaign; (E) egress control, which does not replace a contract condition; (F) reuse of the original's rebuild recipes, recommended for the remaining packages.

## 7. Compatibility with the next baseline (static reading, nothing run on DuckDB 2.0)

| Topic | Reading |
|---|---|
| `gs://` paths | upstream `ingestion/lakehouse.py` uses `Path(...)`, which turns `gs://b/x` into `gs:/b/x` [M]. A direct ATTACH on GCS needs an adapter |
| Old lambda syntax | **two** SQL files of v3.10.0, not one (correction in doc 83) [M]; none in this repository's own code |
| Catalog | new and separate, format 1.0; never mix 1.5 and 2.0 |
| Threads and memory | `async_threads` is new and must be set too. The original measured a peak of 10.7 GB at 30x in another environment; Cloud Run counts temporary files as memory, so 16 GiB may not be enough at 30x [H] |
| Synthea in UTC | 609,078 records instead of 611,144 |
| Highest risk | pipeline image, DuckDB with GCS, inventory and SG1 |
| Can be prepared now | S-01 tools by version, `gs://` adapter, tolerance rule with adversarial tests, image design |

The **offline diagnosis of the libraries inside DuckDB 2.0.x**, asked for on 2026-12-24, is **not done here**. The original has a reading at the provisional commit. It has to be referenced and checked by us at the final one, before PR 8.

## 8. GCS and recovery

Known from S-01 (doc 28) [M]: short-lived tokens work without HMAC; failed statements leave incomplete uploads; the cleanup of orphans failed on GCS; the HTTP log exposes the token. Reported upstream, not tested by us [D]: `httpfs` ignores "create only if absent" on GCS; a first large write
may fail on a new connection; CHECKPOINT on GCS may fail.

| Tests | Where |
|---|---|
| T01 transaction integrity; T02 lost COMMIT reply; T03 unknown state stops; T04 recovery; T05 one effective run per intent; T06 interruption; T07 concurrent writers; T09 orphans; T11 bounded retries; T12 catalog against objects; T14 reconciliation of data; T15 memory and duration | local first, then campaign |
| T08 incomplete uploads; T10 first large write; T13 generations; T16 token renewal; T17 `httpfs` against gcsfuse; T18 Cloud SQL restart during COMMIT | campaign only |

Proposed rules: one key per transaction in the snapshot message; after a COMMIT error, ask the catalog through a new connection; no file cleanup while a transaction is unknown; the single-writer lease is mandatory.
`run_statement()` already returns `needs_reconciliation`; the DuckLake reconciliation function is missing [M].

## 9. CI, before PR 2

Public metadata of 300 of 337 runs, since 2026-12-13 [M]. Successful runs only, from start to last update.

| Workflow | Runs | Median | Maximum |
|---|---:|---:|---:|
| `ci`, pull request | 101 | 86 s | 311 s |
| `ci`, `main` | 81 | 85 s | 220 s |
| `images`, pull request | 101 | 11 s | 233 s |

The daily median of `ci` rose from 74 s (13 December) to **194 s** (24 December); growth of the test suite is the probable cause [I]. In five runs of 24 December the `python` job took 171 to 216 s and set the duration, with 148 to 194 s of unit tests in series [M].
Splitting the tests in three would give about 80 to 90 s for that job [E]. **PR 2 is measured against these figures**; the full suite stays mandatory. Cache is not a priority: installation takes about 5 s, and a cache is a surface for tampering.

## 10. Costs and governance

No account, invoice or resource was read; cost of the analysis: USD 0.00. The figures below are gross list prices of 2026-12-11, **to be checked again**. No earlier financial authorization is presumed valid.

| Campaign | Estimate, USD | Envelope to ask for |
|---|---|---|
| S-02B: C03, C12, C13 and WAL | 0.245 in the worst case [E] | 0.50 |
| S-01B: GCS, Cloud SQL, DuckDB 2.0 | 0.25 to 0.35 [H] | 0.50 |
| C1 at 1x | 2.44; up to 4.95 with combined failures and a 5 h cut [E] | 5.00 |
| 10x and 30x | [P], after C1 | line of 15.00 |

The limit of USD 50 is cumulative. Budget alerts warn, they do not stop. To update: 5 h cut for C1, database role created by SQL, passwords in the Terraform state (RG-25), watcher.
**Recommendation:** S-02B can be the next real campaign, because it uses neither DuckDB nor PyArrow. It needs its own authorization.

## 11. EEF and articles

`pdr.cec/1.0` does not need to change: new fields fit in `extensions`. Missing: UTC of the generator, NDC snapshot, rounding, four separate phases, baseline and package digest per cloud.
Results of G-08, S-01, S-02, the equivalence run and the benchmark are kept as history of v3.10.0 and DuckDB 1.5.6; what depends on DuckDB is repeated.
Results of 1.5.6 and 2.0.x are never in the same comparison between providers; a local measure is not a cloud measure; no ranking of clouds.

## 12. Transfer of learning

| Direction | Learning | State |
|---|---|---|
| GCP to the others | exploited flaw in an embedded library, by reading the source (docs 82 and 84) | sent |
| Others to GCP | the scanner does not associate the CVE with `duckdb`; the inventory must be compared with the bytes | received, **not implemented**: PR 2 |
| GCP to the others | approval bound to image, run and attempt; `Path()` breaks `gs://`; lost COMMIT on remote objects | proposed |

GCP found the problem and is **not yet protected by its own gate**. Proposal: one shared register of alerts, with origin, destinations, date received and proof of correction. No other project was changed. Details of the other projects that this repository had not published were left out.

## 13. Trace to the private reports

| Report | Here | Report | Here |
|---|---|---|---|
| 0 Read first | §1 | 7 CI/CD | §9 |
| 1 State | §4 | 8 Costs and governance | §10 |
| 2 Inventory | §5 | 9 EEF and articles | §11 |
| 3 Security | §1, §2, §5 | 10 Implementation plan | §3 |
| 4 Contract 3.4.0 | §6 | 11 Transfer of learning | §12 |
| 5 Compatibility | §7 | 12 Metrics | §4, §14 |
| 6 GCS and recovery | §8 | Gaps and backlog | the two CSV files |

The reports and their archive stay private. This is a summary, not a copy.

## 14. Corrections, effort and limits

- **Corrected with this PR:** doc 82 expected SG1 to refuse R1 (§1 shows the opposite); doc 83 named one file with the old lambda syntax (there are two); the ADR index said that ADR 0015 was proposed (it is accepted).
- **Effort of the analysis:** 10 min of assisted time, 18:26:12Z to 18:36:30Z on 2026-12-30, shell timestamps [M]; the final check is outside it. The owner's time was not recorded.
- **Limits:** no image was opened, no scanner, container, build or cloud call was run. S3 behaviour was not projected onto GCS.
