# 53. A24A-HIST: classification of the historical EEF-scan findings (offline)

Status: merged (PR #22, `3f9611c`); owner decisions in §8. Evidence: `docs/evidence/a24a-hist/` (builder
`tools/evidence/hist_findings.py`, tests `tests/test_a24a_hist.py`). Nothing was rewritten, suppressed
or allow-listed. The scanner, its patterns, the sanitizer and the EEF Kit are unchanged. No cloud.

## 1. Scope and reproduction (fixed)

| Item | Value |
|---|---|
| Command | `python3 tools/eef/eef.py scan docs/evidence` (provider `gcp`, the default), run from the root of a `git archive <commit> docs/evidence` tree |
| Tool | EEF Kit 1.0.0; SHA-256 of `tools/eef/eef.py`, `eef/core/sanitize.py`, `eef/providers/gcp/patterns.py` in `scope.json` |
| Commits | `00a0fde` (`main` when the 132 were first recorded, A24A-SIGN.1.1) and `7e63209` (`main` at the start of this phase) |
| Scope | all of `docs/evidence` as committed; no exclusion |
| Result | 132 findings, exit code 1, at both commits [M] |
| Finding set | the output lines without the final count line, UTF-8, newline-terminated; SHA-256 `73a7656d5b59080935940623107b04f7719e0d28d9f0e0ecfc47de83af3d1c1e`, identical at both commits [M] |

`findings.json` lists the 132 lines (path, kind, detail) without values. The test
`test_2_set_hash_recomputes_from_rows` rebuilds the hash from them. Before this phase, the repository
recorded only the count (doc 05 row A24A-SIGN.1.1, release plan, HANDOFF, WORK_LOG). The tree of
`docs/evidence` and its hash are now pinned in `scope.json`.

## 2. 132 reported against 131 counted

- Every record found gives 132: doc 05, release plan, HANDOFF, WORK_LOG, the SIGN.1 critical-path plan
  outside the repository, and the session logs.
- No record of a count of 131 was found in the repository, the local run caches or the session logs.
- The reproduction gives 132 at both commits, with the same hash. The set is kept as it is; no count was
  adjusted.
- **Hypothesis [H], refuted 2026-12-16:** 131 was thought to be the count without the single finding of
  the v0.1.0 price snapshot (H001). That finding is an ipv4 one; see the correction below.
- **Correction (owner, 2026-12-16).** 131 was not a scan run. It is the sum of the category counts reported
  earlier: 14 + 14 + 44 + 11 + 26 + 22.

  | Category | Reported earlier | Measured |
  |---|---|---|
  | secret assignment | 14 | 14 |
  | e-mail (plain 6, url-encoded 8) | 14 | 14 |
  | archive and gzip metadata (28 + 16) | 44 | 44 |
  | 12-digit number | 11 | 11 |
  | **resource uuid** | **26** | **27** |
  | ipv4 | 22 | 22 |
  | Total | 131 | 132 |

  The whole divergence is one resource-uuid finding (27 measured against 26 reported). The 132
  reproduced findings are the reference. The historical divergence stays documented here and is not
  rewritten.

## 3. Historical findings versus the current tree

| Introduced in | Findings |
|---|---|
| `a486f98` (G-00, price snapshots v0.1.0) | 1 |
| `8f7a94e` (v0.3.0) | 82 |
| `024d9ee` (v0.4.0) | 49 |
| Evidence added after v0.4.0 (A-09 onwards, including this phase) | **0** |

All 132 are historical: the 48 files holding them date from v0.1.0–v0.4.0. 46 of these files have never
changed since; two (`synthea-equivalence.json`, `vulnerability-inventory.json`) were edited only in
v0.4.0. The current tree adds no finding: every later evidence directory, including `a24a-hist`,
scans clean.

## 4. Classification

Each finding was traced back to the bytes it points at (gzip stripped, tar member read). The matched
values were located again with the scanner's own rules and decoding. Every value had to be explained by
exactly one named rule; a value without a rule makes the finding `inconclusive`. A finding takes the worst
class of its values. Values and their context stay in a private working tree; the evidence holds paths,
kinds, rule ids and counts.

The unit of the class counts is the finding. The unit of the rule counts is the matched value. The two are
never summed.

| Class | Findings |
|---|---|
| Confirmed exposure | **0** |
| Proven false positive | 46 |
| Non-sensitive identifier | 86 |
| Inconclusive | **0** |

| Scanner kind | Findings | Class | Rule (values) | Evidence of the class |
|---|---|---|---|---|
| sensitive value ipv4 | 21 | false positive | IP-VERSION (289) | four-part software versions (jackson 2.13.4.2, FHIR core 6.9.4.2, OpenJDK 21.0.13.1, zlib 1.3.1.2…), in version fields or advisory text |
| sensitive value ipv4 | 1 | identifier | IP-DOC-EXAMPLE (2) | example addresses printed in the provider's public pricing page, inside the v0.1.0 price snapshot |
| sensitive value secret assignment | 14 | false positive | SECRET-CPE (56) | CPE 2.3 strings of the Debian packages base-passwd and passwd (`cpe:2.3:a:base-passwd:base-passwd:…`) |
| sensitive value 12-digit number | 11 | false positive | N12-TIMEOUT (11) | Grype configuration `update-download-timeout` (300 s in nanoseconds); the only 12-digit value; not a project number |
| sensitive value resource uuid | 27 | identifier | UUID-CNA (4967), UUID-DUCKLAKE-OBJECT (292), UUID-IN-URL (12), UUID-SYFT-NAMESPACE (11) | NVD source ids of CVE numbering authorities; DuckLake file names (UUIDv7) of the S-01 run in a project deleted 2026-12-11 (`inventory-after-cleanup.json`: `DELETE_REQUESTED`, billing disabled; bucket name already a placeholder) or of the local simulation probes; message ids in public advisory URLs; random Syft SPDX namespaces |
| sensitive value email | 6 | identifier | EMAIL-CNA, EMAIL-SPDX, EMAIL-IN-URL, EMAIL-PKG-VERSION | public CNA contacts (NVD source), public package maintainers in SBOMs, list addresses and message ids in advisory URLs; `<package>@<version>.Final`-style strings are false positives inside the same findings |
| sensitive value url-encoded email | 8 | identifier | EMAIL-IN-URL | mailing-list addresses in public advisory URLs (lore.kernel.org, lists.fedoraproject.org) |
| archive owner metadata | 28 | identifier | TAR-OWNER-ROOT (28) | members owned by `root`, uid/gid 0, in the HAPI regression report archives |
| gzip original filename metadata | 16 | identifier | GZ-NAME-PUBLISHED (16) | the gzip header name equals the published file name without `.gz` |

**Owner identifiers.** The private identifier list (outside the repository) was checked against every
value; matches 0. No project number, project id, service-account address, local path or credential
was found. The earlier review ("public third-party data and metadata, no owner identifier, no active
credential") is confirmed by measurement. The S-01 UUIDs, 12-digit values and IP addresses, left open
then, are now classified.

## 5. Proposed actions (proportional; none implemented)

| Risk | Proposal | Needs |
|---|---|---|
| None found (0 exposure) | No history rewrite, no deletion, no republication of historical evidence | — |
| Re-review cost on every full scan | Record this set (hash `73a7656d…`) as the classified historical baseline, so that a future full scan reports only differences from it; keep it outside the scanner, as a reviewed record, not an allow-list | owner decision |
| Archive and gzip metadata in future evidence | New evidence already goes through `safe_publish`, whose outputs scan clean. Keep it the only path for evidence that contains archives | none (already in force) |
| Scanner precision (versions read as IPv4, CPE read as a password, timeout read as a project number) | Report to the EEF backlog as precision observations for the provider-neutral core; do not change patterns here | EEF owner decision |
| 131 divergence | Closed: an earlier category sum, one resource uuid short (§2) | — |

## 6. Acceptance

| Criterion | Result |
|---|---|
| All findings counted or divergences justified | 132/132 classified; the 131 divergence is explained (§2): one resource-uuid finding missing from an earlier category sum |
| Classifications backed by evidence | every value explained by a named rule; 0 unexplained values |
| No generic sanitization exception | none created; sanitizer, scanner and Kit unchanged; this evidence scans clean with 0 replacements |
| Protected files and EEF Kit | 150 intact; Kit `70718580…` |
| Four checks green on the exact head | recorded in the PR |

## 7. Limits

- The rules are checked against these 132 findings only. A future finding of the same kind is not
  pre-classified.
- The match for the owner identifier covers the private list given. It does not prove that no other
  personal datum exists outside the scanner's kinds.
- Effort: about 20 min of agent wall-clock [M] (01:08Z to about 01:28Z), inside the 20–30 min estimate.
  Human effort not measured. Cloud cost USD 0.00.

## 8. Owner decisions (2026-12-16, after the merge)

- **Baseline:** the 132 findings (set SHA-256 `73a7656d…`) are approved as the classified historical
  baseline. No automatic exception, allow-list or suppression follows from it. A future full scan is
  compared against it by review.
- **Scanner precision:** the notes of §5 go to the EEF backlog (release plan EEF-PREC), with no
  implementation.
- **Reference:** the 132 reproduced findings are the reference; the 131 divergence stays documented
  (§2).
- **Scope of the classification:**
  - It does not invalidate earlier incidents (doc 31) or their records.
  - It does not authorize disclosing any private identifier. The classes describe the published
    values only.
