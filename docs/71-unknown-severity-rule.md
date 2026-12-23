# 71. SG1: findings of unknown severity (gate 1.10.0, anchor sequence 5)

Status: **implementation prepared; it takes effect only with the owner's merge**. Authorized by the owner on 2026-12-23
(doc 05, "Unknown severity in SG1", alternative A), from `main` `6146721`. Offline: nothing was pulled, built, scanned or run.

## 1. The gap

SG1 blocks Critical, known exploited and untriaged High findings. A scanner reports `Unknown` when its feed carries no
score, and SG1 let those through without a word (reproduced through the unchanged pipeline [M]). A missing or
unrecognised severity in the conventional scan passed as well. This matters most for distributions whose feed often has
no severity: the image studied for `probe-b2` has at least three such CVEs, one of them (CVE-2026-154165) High for the
CVE Program and NVD [M, public records of 2026-12-23].

## 2. The rule

Every finding of unknown severity, in either scan and whatever a baseline says, blocks unless the candidate's triage file
evaluates exactly that finding. Missing, null, empty and unrecognised values count as Unknown. The labels are read in any
case, so `critical` is Critical. Thresholds and the High rule are unchanged.

The severity is **computed by the gate, not believed from the entry**: the entry names raw official records committed
with the candidate, and the gate reads the scores from their bytes, from the run's commit.

| Situation | Reason code |
|---|---|
| No entry | `unknown_severity_not_evaluated` |
| Critical in any source: either record (any scorer), or the scanner's data for a related identifier | `critical_present` |
| Known exploited: scanner (finding or related identifier), CISA date in NVD, KEV or SSVC `active` in the CVE record | `kev_present` |
| No usable score, CVSS v2 only, a CVSS version not supported, record not published, rejected or disputed, no CVE related | `unknown_severity_inconclusive` |
| Anything else wrong with the entry or its evidence (section 3) | `unknown_severity_evidence_invalid` |

Critical and exploitation are not triageable: no entry changes them. An accepted High is an individual evaluation, not a
remediation or a risk acceptance; SG4 still needs the human approval, and the SG1 result lists every accepted entry.

## 3. The entry

Key `<finding id>|<package>` in the candidate's triage file; an id alone is refused as generic.

| Field | Rule |
|---|---|
| `schema` | `pdr.unknown-severity-triage/1.0`; exact set of fields |
| `id`, `package`, `version` | exactly the finding's; a new package version needs a new evaluation |
| `cves` | exactly the CVEs the scanner relates to the finding, sorted |
| `evidence` | for each CVE, one CVE Program record and one NVD record: `cve`, `source` (`cve`, `nvd`), `path`, `sha256`, `retrieved_at` |
| `classification` | equal to the highest severity of all sources |
| `divergence` | the explanation when the sources disagree (at least 80 characters); `null` when they agree |
| `justification` | at least 80 characters; the same text for findings with different CVEs is refused |

Records live under `security/candidates/evidence/<candidate>/` and are valid for **7 days**, because a CVE without a
score today can have one tomorrow. NVD's own answer time is used; the CVE record has none, so its `retrieved_at` is
declared. NVD must have been consulted, but may still be unscored if the CVE Program record has a score.

`python3 tools/security/severity_evidence.py <CVE> --out security/candidates/evidence/<candidate>` collects both records
from two fixed public addresses, without credentials or redirects. It is run by a person, never by a workflow or the gate.

`tools/checks/check_repo.py` skips only its e-mail pattern in that directory, because NVD names its sources by role
address and the records are kept byte for byte. All other patterns still apply there.

## 4. Also corrected

When a scanner reports the same finding twice, the last one used to win. Now the worst severity and a known exploitation
are kept. None of the committed scans has such a pair with different severities [M].

## 5. Verifier and anchor

Gate 1.9.0 → 1.10.0. Anchor 1.4.0, sequence 5: pins the new verifier and lists the previous one (`cb00427f…`) as
superseded, so neither sequence 4 nor its verifier can come back. The policy stays 1.4.2 (`a69ba2e0…`): approvals
disabled, no grant. `sg1_inspect.py` and `unknown_severity.py` are not in the verifier bundle, as SG1 never was; they are
bound by the run's commit. The digest changes through the gate version and `scan_compare.py`.

## 6. Effect on the candidates

Counts from the committed scans of v0.3.0 and v0.4.0 [M]; a new scan may differ.

| Candidate | Unknown findings | Effect |
|---|---|---|
| `probe-b2`, current base | 0 (`python-base`) | none; still blocked by doc 69 |
| `probe-b2`, base under study | at least 3, from public metadata | one entry each, before its own PR can pass |
| R1 DuckDB | 0 in the base; compiled components not scanned yet | its specification has no triage file, so any Unknown blocks; R1 stays blocked |
| pipeline, api, generator | 0 | none |
| HAPI (upstream, rc1, rc2) | 1 | one entry |
| PostgreSQL base, legacy-db | 5 each, Go identifiers | one entry each; the scanner relates one CVE to every one |

**AWS and Azure.** The module is standard-library Python over scanner JSON and public records. It names no cloud,
registry, candidate or distribution (tested), reads nothing from the runner, and needs no secret. Another implementation
takes the module, the collector and the entry format as they are; only the directory of the records is a repository
convention. Nothing was changed in those repositories.

## 7. Limits

- It trusts the scanner to relate the right CVEs. A finding with no related CVE is refused.
- A Critical label published only by a source outside the two records and the scanner's data is not seen. A person has to
  look for it when writing the justification, whose truth the gate cannot check.
- The gate checks the records' hashes and content, not that they came from the official servers. The review of the PR and
  a new collection can.
- The 7 days mean that entries are collected again before a later run, by a PR.

## 8. Tests

`tests/test_unknown_severity.py` (33): refusals, Critical and exploitation, acceptance, real records, the whole pipeline,
the collector and scope. 59 mutations, each caught (four only after the tests were strengthened).

## 9. Next, each with its own authorization

1. Merge of this PR.
2. Policy and anchor sequence 6 for the new probe base.
3. The Dockerfile with its individual triage. R1 stays blocked and separate.
