# 102. Policy 1.5.10 and anchor sequence 22: run window E for probe version 4

Status: **merged in PR #81 as `71ddf7f`; used in one run, all criteria met, and closed by [doc 103](103-policy-1-5-11-window-e-closed.md)**. Kept as written. Preparation authorized by the owner on 2026-12-24 (doc 05, "Run window E"), from `main` `f5a6142`. The merge, the dispatch and each approval need their own
authorization. Nothing was built, scanned, dispatched or run, and nothing is scheduled. **R1 stays blocked.**

Labels: [M] measured or read; [E] estimate; [H] hypothesis.

## 1. Contents

**Policy 1.5.10**, `972bb6fe3b20f78420a43ce6178e6f071bac3686d98c668a9f611597d09b36c9`, is 1.5.9 with the differences of every window. A test undoes them and gets back the digest of 1.5.9.

| Difference | Detail |
|---|---|
| Approvals | enabled |
| Four grants, all for the pinned scanner `anchore/grype:v0.122.1` | `pull`, `db-update`, `artifact-read` and `tool-execution`, from 2026-12-24T11:30:00Z to **2026-12-24T15:00:00Z**: 3 h 30 min. The last is bound to the database of §2 |
| R1's three entries are absent | the gate refuses R1 before any download. The closing policy puts them back |

**Anchor sequence 22**, version 1.21.0, pins 1.5.10 and lists 1.5.9 as superseded. **Changed besides:** the database locator, and two entries in the probe's triage (§3).
**Unchanged:** rule A, verifier 1.16.0, gates, workflows, recipe, probe, checker, and the criteria of doc 99.

## 2. Confirmations, 2026-12-24 10:52Z to 11:05Z [M]

| Item | Result |
|---|---|
| Integration of PR #80 | merged by the owner as `f5a6142`; tree equal to the reviewed head `140e112`; `main` CI 51569601736 green; no active run |
| Recipe on `main` | `e5ad103f…2ff7`, the one policy 1.5.9 authorizes |
| **Snapshot** | built 2026-12-24T06:22:58Z; 242,112,372 bytes, no redirect; SHA-256 `201570a2b35b41bea692b4e9aa0a059a1c0dc154f2cc0e4448985db0d04fe11f`, equal to the official list. The build time inside is the same. Copy deleted |
| Exploited list (KEV) | version 2026.12.23: none of the CVEs evaluated |

**What is new in it.** The database was read as data, without the scanner, and compared with the previous one, with which this base passed the gate yesterday. All identifiers, severities, ranges and exploitation marks were compared.

- Supplier's feed: no change for the 35 packages of the base, nor for the packages they are built from.
- NVD, for the products of the base: **only SQLite gained entries**, four of them.

| CVE | Severity | Effect in SG1 |
|---|---|---|
| **CVE-2026-154739**, **CVE-2026-154740** | High (8.5 and 7.8, by CVSS 4.0 and 3.1) | would block; triaged in §3 |
| CVE-2026-154741, CVE-2026-154742 | Medium (4.8 and 4.4) | do not block. For the second, a proof of concept exists |

That the scan will give exactly this is [H]. **Any other High, Unknown, Critical or exploited finding still blocks**, and the run stops.

## 3. The two SQLite findings: assessed one by one, still visible

Authorized by the owner for **probe version 4 on this base only**, on conditions. All were met:

| Condition | Result [M] |
|---|---|
| Severity | High in the CVE record. NVD repeats it, and its own analysis is pending |
| Versions | up to 3.55.0, built with FTS5. The base has 3.55.0-r0, and its library contains FTS5: **the vulnerable code is in the image** |
| Exploitation | not in KEV; CISA's own assessment (SSVC): none |
| Fix | only in SQLite's source, of 2026-12-16. No release after 3.55.0, no newer package of the supplier, and the base's tag still names the same digest |
| How it is exploited | 154739: running SQL that makes a full-text table with a page size of 65536, then a `NEAR` query. 154740: a hostile database file, or SQL that builds a malformed index, then a prefix query |
| **Not reached** | static analysis, below |

**Static analysis.** `tools/evidence/static_reach.py` read the 35 packages of the signed list, in their exact versions, from the supplier's public repository. It executed nothing. Result: [static-reach-sqlite.json](evidence/window-e/static-reach-sqlite.json).

- In the whole base, one file is linked to SQLite: Python's `_sqlite3` module.
- From the probe, 411 modules were followed, **counting every import, also in functions never called**. None is `sqlite3`, and no library so reached is linked to SQLite.
- Control: the same analysis finds both when it starts from `sqlite3`. No file was left unread, and the packages contain no start-up hook.
- The probe starts only itself (the health command and one check) and a one-line `print`. The health check of the image is the same program with `--health`.
- The gate starts nothing else inside the image.

**Limits:** that these packages are, byte for byte, the ones in the image is [H]; name and version come from the signed list. "Not reached" is neither a fix nor a risk acceptance.

**Binding.** Each entry names the digests of the base, recipe, probe, inventory, snapshot and official records, and ends with the window. It is void if one of them changes, the severity becomes Critical, exploitation is reported, or a fix is published.

- SG1 reads only the identifier and the package. The rest is enforced by the policy (hash of the recipe, snapshot, time) and by tests in CI.
- **The closing removes both entries.** A test fails if they stay after the window.
- R1 has no triage file, and a test keeps it so. The findings are not filtered: the scan still reports them, and they are counted.

The older evaluations rest on the same base and packages, and their reasons hold for version 4: it parses no XML, resolves no name, and has no C++ extension.

## 4. What the campaign is bound to

The reviewed head is the last commit of this pull request; the merge must have the same tree; the dispatch authorization names the merge commit; nothing else is merged before the closing.

| File | SHA-256 |
|---|---|
| `candidates/probe-b2/probe.py` | `d06603eb89c51c38939ccb71474d98c99c348e992d7f91190424d7deb4ac3989` |
| `candidates/probe-b2/Dockerfile` | `e5ad103f18a95d29eadf2a07730007315ce16f4e9b910e9b2b0561c4fb812ff7` |
| `candidates/probe-b2/inventory.json` | `eb18443947b957fc331b29e64dc48035718d13e1dbcc7a2f35c90ad067139c40` |
| `security/candidates/probe-b2.triage.json` | `a17f0f4c95baf6b68c544bd2bf702d7c00c8e4f6e78adb7963282441b5a59cd4` |
| `security/vulnerability-db.json` | `0e67321dc27f58856fcad14f9d087e13e0203805b4bc9be32fd7e6c662ed77b3` |
| `tools/security/gate/producers.py` | `79c983453220727afcf03a7e4f1af89c9d01fec0234ba497fc52fe2e82d829c6` |
| `tools/evidence/probe_check.py` | `82902576c3230511ee55e704047246dab8443e656ce697c016df7747089f7389` |

## 5. Time limits

| Limit | UTC | Brasília |
|---|---|---|
| Grants begin; without the merge they have no effect | 2026-12-24 11:30 | 2026-12-24 08:30 |
| Latest merge of this pull request | 2026-12-24 12:30 | 2026-12-24 09:30 |
| Latest dispatch | 2026-12-24 12:45 | 2026-12-24 09:45 |
| **Last approval** | **2026-12-24 13:45** | **2026-12-24 10:45** |
| Merge of the closing | 2026-12-24 14:45 | 2026-12-24 11:45 |
| **End of the grants** | **2026-12-24 15:00** | **2026-12-24 12:00** |
| Official records expire | 2026-12-30 14:16 | 2026-12-30 11:16 |

**Is the margin enough?** Yes. The longest job so far took 104 s, and build plus execution, with both approvals, took 6 min in window C [M]. The probe now takes about 10 s more [E]. After the last approval there are 75 min for the last job, the check of the evidence and the closing.

- The workflow allows a job 4 h, more than this window. A slow job is stopped by the gate: the grants are checked again before the database is imported and before each scan.
- The limits before 15:00Z are kept by the owner and the agent; only the grants are enforced by the gate.
- **If a limit passes, the window is not extended or renewed**, and the closing starts.

## 6. The campaign: one run, two approvals, no re-run

Only `probe-b2`, attempt 1. Before each approval the agent gives run ID, environment, purpose, the exact comment and the time left.

| Step | Who | What | Must happen |
|---|---|---|---|
| Dispatch | bot, when authorized | `candidate` on the merge commit | one run |
| **Approval 1**, `gcp-candidate-build` | owner | `build probe-b2 run <run> attempt 1` | GP.1, GP.2; SG0 to SG3 pass; new image ID |
| Comparison | agent | `summary.txt` against [doc 99](99-probe-version-4.md) §4, character by character apart from the digests | equal; the agent reports before approval 2 |
| **Approval 2**, `gcp-candidate` | owner | `approve <image ID> run <run> attempt 1` | GP.1 to GP.4; the probe runs once |
| Check | agent | files in two copies, digests, `probe_check.py --version 4 --summary` | **IS.1 to IS.11, HC.1, HC.2, EV.1, EV.2**, all `applied` |

**Limit of the health check evidence** (doc 100 §4): the run shows that the check is declared, works, was disabled by the option and was not seen running. It does not show that Docker would have run the check without the option. The report repeats this.

## 7. When to stop

At once, without a retry, a re-run or a change of criteria, in the cases of doc 89 §5 and doc 99 §5, and also if:

- SG1 names any finding not evaluated, or gives another severity or exploitation for the two of §3;
- a fixed package or base is published before approval 2, in the check the agent makes before the dispatch;
- the image ID is one of an earlier campaign (`sha256:6d5d48c6…`, `sha256:68982d5b…`), or a hash of §4 differs;
- a limit of §5 passes.

The result is recorded as it came. To stop a waiting job, the owner rejects it; a running one, the owner cancels it.

## 8. Closing

1. At the end or at the first stop, the agent saves the evidence and prepares the closing draft PR at once: approvals disabled, no grant, R1's entries back, the two entries of §3 removed, **anchor 23**.
2. The owner merges. If that is late, from 15:00Z every run is refused before any download or build [M, tested].

If this pull request is not merged by 12:30Z, it is closed without merge.

## 9. Tests

New `tests/test_policy_1_5_10.py` (11 tests): exact digest, differences and grants; edges to the second; another snapshot, tool or pin refused; R1 can be neither pulled nor built; inside the window the probe passes every authorization and stops at the hash of a fake database; outside it nothing is pulled or built; hashes and times of this document.
New `tests/test_static_reach.py` (5) and six tests of the bound triage. Earlier anchors equal the merged ones.
Full suite: **2,057 tests**, no failure, 8 skipped, 1 expected failure [M]. Deliberate defects: **36 of 36 caught**, with a passing control [M]; one escaped at first, because the official records were not bound by hash, and now they are.

Global progress: about 45% (44.8), unchanged.
