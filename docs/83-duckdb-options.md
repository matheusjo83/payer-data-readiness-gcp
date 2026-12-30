# 83. DuckDB: the exploited flaw and three ways forward (D6)

Status: **draft PR, documentation only**. Authorized by the owner on 2026-12-23 (doc 05, "D5 to D7"), from `main` `419c9d7`.
Public metadata, official pages and file hashes only; no component source was downloaded and nothing was run or built. The recipe, policy 1.5.4, anchor
sequence 11, verifier 1.11.0, the workflows and the absence of grants are unchanged. **R1 stays suspended.**

**Update 2026-12-23:** merged as `96dd66d` (PR #65). **D8** approved as strategic direction only, without changes in the original project; baseline v3.10.0 is kept. **D9:** ADR 0020
accepted in concept, without operational effect. **D10:** the owner takes the alert to the other projects. See [doc 85](85-independent-gcp-sequence.md).

Labels: [M] read or measured; [E] estimate; [H] hypothesis. "Baseline" is the original project at v3.10.0, pinned in `upstream.lock`.

## 1. Summary

- The flaw is confirmed by its official sources: Critical, and exploited in practice.
- The official correction exists in DuckDB 2.0.1. The file defective in 1.5.6 is the same file that 2.0.1 replaced, so the correction fits 1.5.6 exactly.
- DuckDB 1.5.6 has **two more memory flaws** in reading Parquet, already corrected in the 1.5 branch but not released. No CVE was found for them, so
  **a scanner would not report them**.
- The baseline **does not run unchanged on 2.0.1**: one macro uses a syntax that 2.0 disables.
- **Recommendation:** move to the 2.0 line, but **through a new version of the original project**, so that the clouds stay comparable. Keep the backport as a
  contingency, and R1 suspended meanwhile (§6).

## 2. CVE-2026-111497, checked in official sources

| Question | Answer [M] | Source |
|---|---|---|
| What | out-of-bounds write in the Brotli decoder; possible remote code execution | [CVE record](https://www.cve.org/CVERecord?id=CVE-2026-111497), by Google |
| Published | 2026-10-22; record updated on 2026-12-03 | same |
| Affected | Brotli 1.0.3 to 1.0.9, 1.1.0 and 1.2.0 | same |
| Corrected | 1.0.10, 1.1.1 and 1.2.1, of 2026-10-21 | [Brotli releases](https://github.com/google/brotli/releases) |
| Class | 9.2 (CVSS 4.0, Google); 9.8 (CVSS 3.1, NVD): **Critical** in both | [NVD](https://nvd.nist.gov/vuln/detail/CVE-2026-111497) |
| Exploited | **yes**: in CISA's list since 2026-10-27, action due by 2026-11-10; CISA also records "exploitation: active". Use in ransomware: unknown | [CISA](https://www.cisa.gov/known-exploited-vulnerabilities-catalog?field_cve=CVE-2026-111497) |
| Probability of exploitation | EPSS 0.99999, on 2026-12-23 | [FIRST](https://api.first.org/data/v1/epss?cve=CVE-2026-111497) |
| DuckDB | NVD lists it as affected **up to 2.0.0** | NVD |

The known exploitation is of the Brotli library in general. **None of these sources reports exploitation through DuckDB.** In DuckDB, the way in is a crafted
Parquet file compressed with Brotli (doc 82 §1).

**State of the correction in DuckDB**, by the Git hash of `third_party/brotli/dec/decode.cpp`:

| Where | Hash | State |
|---|---|---|
| 1.5.6, the 1.5 branch, 2.0.0 | `2ee17d69…` | defective, the same file in the three |
| 2.0.1 and `main` | `80de9616…` | corrected ([PR 27791](https://github.com/duckdb/duckdb/pull/27791), merged by the maintainers) |
| [PR 29389](https://github.com/duckdb/duckdb/pull/29389), backport to 1.5 | `80de9616…` | the same corrected file; open since 2026-11-25, from an outside contributor, with no answer from the maintainers |

The second changed file, `include/brotli/decode.h`, follows the same pattern (`2288009c…` to `cf59ce07…`). DuckDB kept the version text 1.1.0 after the correction.

## 3. What else is pending in 1.5.6

The 1.5 branch is 8 commits ahead of 1.5.6. Among them, [PR 27143](https://github.com/duckdb/duckdb/pull/27143) of 2026-10-14 corrects two writes outside the memory
area when reading a crafted Parquet file. DuckDB 2.0.1 also has further checks of Parquet values, of 2026-11-11 ([PR 28654](https://github.com/duckdb/duckdb/pull/28654)),
that were not seen in the 1.5 branch.

So correcting only Brotli would satisfy the scanner's list and leave known flaws in the same reader. Any option that keeps 1.5 must include both.

## 4. The three options

| | 1. Official correction applied to 1.5.6 | 2. Next 1.5 release | 3. DuckDB 2.0.1 |
|---|---|---|---|
| Exists today | the files do; the package does not | **no**: not in the [calendar](https://duckdb.org/release_calendar), no date | yes, since 2026-11-20 |
| Brotli | corrected, by the hash of 2.0.1 | only if the maintainers accept the backport | corrected |
| Two Parquet flaws (§3) | need a second backport | already in the branch | corrected |
| Baseline v3.10.0 | version kept | `duckdb==1.5.6` must become 1.5.7 | major version changes; one macro fails |
| ADR 0018 | needs an exception: it forbids patches | new source identities | must be replaced |
| Gate | NVD still matches by version: needs rule B (ADR 0020) | probably the same, until NVD is updated [H] | DuckDB itself no longer matches; its Brotli copy, still named 1.1.0, does: needs rule B |
| Support | ends in **March 2027** | ends in **March 2027** | at least until **October 2027** |
| Who maintains the correction | **we do** | DuckDB | DuckDB |

**None of the three passes the present gate without rule B**, or without a corrected version text in DuckDB's copy. The Critical flaws of Mbed TLS, httplib and
Thrift (doc 82 §3) remain for options 1 and 2; for option 3 the copies must be read again.

## 5. Compatibility

| Part | Options 1 and 2 | Option 3, DuckDB 2.0.1 |
|---|---|---|
| **DuckLake** | same extension commit for option 1; same catalog format 1.0 | extension 2.0, format 1.1. It [reads and writes](https://ducklake.select/docs/stable/duckdb/migrations/upgrading_to_ducklake_1_1) 1.0 catalogs without migrating. **Migration is only on request and cannot be undone.** A new catalog is created as 1.1 unless told otherwise, and 1.5 cannot open it [M] |
| **httpfs** | same commit for option 1 | new commit `f71cfdb4`, 387 commits later. S3 keys in the address are no longer accepted by default [M]. Google storage must be tested again [H] |
| **postgres_scanner** | same commit for option 1 | new commit `8b9d0bbe`, a different branch (193 commits ahead, 26 behind) [M]. CDC and the catalog use it |
| **dbt** | no change | dbt-duckdb 1.11.0 accepts the version by its limits, but is older than 2.0. **1.12.0** (2026-12-14) is the first that names 2.0.1 [M]; it also changes the baseline |
| **Splink 5.0.0** | no change | accepts by its limits (`duckdb>=0.9.2`); its own development still pins 1.5.6, and no statement about 2.0 was found [M] |
| **Python** | no change | 3.11 or later: 3.12 is fine. Some functions were removed; the baseline's uses that were found (`execute().df()`) are not in the [list of removals](https://duckdb.org/docs/2.0/clients/python/migration) [M] |
| **Build recipe** | same as doc 82; option 2 needs new hashes | C++17 instead of C++11; ICU and the old parser no longer in the core. New lock, new inventory, new reading of the source |

**The baseline on 2.0, by reading v3.10.0 against the [migration guide](https://duckdb.org/docs/2.0/operations_manual/migration.html):**

| Change in 2.0 | In the baseline |
|---|---|
| The syntax `x -> …` is disabled | **found**: `dbt/macros/npi_check_digit_valid.sql`, lines 10 and 12. It fails, unless the session sets `lambda_syntax = 'enable_single_arrow'`, which 2.1 removes. **Correction 2026-12-30:** `dbt/models/marts/provider_access/fhir_explanation_of_benefit_basis.sql` (lines 31, 35, 38 and 42) uses it too ([doc 104](104-resumption-analysis.md) §7) |
| An error inside a transaction cancels it whole | to be tested: `fhir/publish.py` and `ingestion/cdc_legacy.py` have explicit transactions |
| New database files cannot be read by 1.5 | the lakehouse catalog is in PostgreSQL, so not affected; local DuckDB files must not be shared between versions |
| Integer division by zero gives an error; a column created only with `NULL` has another type; `~` and `MERGE` behave differently | **not checked**: needs the test campaign. These may change results or stop a model |

## 6. Effort, maintenance and recommendation

| | Option 1 | Option 2 | Option 3 |
|---|---|---|---|
| Regression | all local cases again, as a check of no change: the 19 cases of doc 42 in 2 rounds, and the self-check | the same, plus the differences of the release | the same, plus the four changes above, catalogs 1.0 and 1.1, the dbt, Splink and Google storage tests, and new expected results where a change is legitimate |
| Rows of the matrix involved | 9 to 11 of 28 [E] | the same | the same, and each must be shown again against a **new** reference |
| Pull requests until the recipe is ready [E] | 3 to 4 | 2 to 3, after a release that may not come | 6 to 9 |
| Machine time | small: the last campaign took about 4 minutes per round [M] | small | small; the effort is analysis and review |
| Later maintenance | ours, for each new flaw; ends with the series in about two months | DuckDB's, for the same period | DuckDB's, at least ten months |
| Comparison with the original and AWS | kept | kept only if all adopt it | **broken if only GCP moves** |

**Recommendation**

1. **Destination: the 2.0 line, adopted first by the original project** in a new release, then by each cloud. The original pins 1.5.6, and moving only GCP would
   compare different engines. This is the owner's decision, in that project; nothing is changed from here.
2. **Prefer 2.0.2 to 2.0.1** if the study starts in January: it is planned for 2027-01-13, and DuckDB itself advises critical systems to wait for corrections.
3. **Option 1 as contingency**, only if an image is needed before that. It needs rule B in force, a change to ADR 0018, and **both** corrections, taken from versions
   published by DuckDB and not from the open pull request.
4. **Option 2 is only monitored.** If 1.5.7 appears with both corrections, it replaces option 1.
5. **Review dates:** 2027-01-13 (planned 2.0.2) and 2027-02-01, one month before 1.5 loses support.

R1 stays suspended in every case. The gate PR (temporary area, inventory rule, D7) and the probe run do not depend on this choice.

## 7. D7 and the progress metric

- **D7 approved:** the design of doc 82 §7, without any change to SG1's decision. It is implemented only in the gate PR, which needs its own authorization.
- **Metric adopted:** the weights and criteria of doc 82 §8 are the reference from now on. This document completes no item, so the total **stays at 42%**.

## 8. Decisions needed

| # | Decision | Recommendation |
|---|---|---|
| D8 | Direction for DuckDB | 2.0 through a new version of the original project; option 1 as contingency; option 2 monitored |
| D9 | [ADR 0020](adr/0020-evidence-for-version-matches.md), rule B | review the text; approve, change or refuse. It has no effect while it is a draft |
| D10 | [Technical alert](84-technical-alert-brotli.md) | decide whether to take it to the original and AWS projects |

## 9. Limits

- Compatibility comes from official documents and from reading public files of the baseline. Tests, documents and evidence folders were left out of that reading. Nothing was run on 2.0.1.
- The baseline was searched by text patterns; a use written in another way could be missed.
- The effort figures are estimates, not measurements. The embedded libraries of 2.0.1 were not read.
