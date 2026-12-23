# 95. Policy 1.5.7 and anchor sequence 17: run window D for probe version 3

Status: **merged in PR #74 as `070a449`; the campaign passed and the window is closed by [doc 96](96-policy-1-5-8-window-d-closed.md)**. Kept as written. Preparation authorized by the owner on 2026-12-23 (doc 05, "Run window D"), from `main` `2d5066a`. The merge, the dispatch, each step of the campaign and the deletion of §5 need their own
authorization. Nothing was built, scanned, dispatched or run, and nothing is scheduled. **R1 stays blocked.** N3 and N10 stay pending, before R1.

Labels: [M] measured or read; [E] estimate; [H] hypothesis.

## 1. Contents

**Policy 1.5.7**, `ac7f2a54defb65b5a0b54c05c10d3eb3ca615267fb669b64499c1cecac84b43b`, is 1.5.6 with the same three differences as window C (doc 92 §1). A test undoes them and gets back the digest of 1.5.6.

| Difference | Detail |
|---|---|
| Approvals | enabled |
| Four grants, all for the pinned scanner `anchore/grype:v0.122.1@sha256:66158370…` | `pull`, `db-update`, `artifact-read` and `tool-execution`, from 2026-12-23T21:45:00Z to **2026-12-24T06:20:00Z**: 8 h 35 min. The last is bound to the database of §2. The two that read or scan have no network |
| R1's three entries are absent | the gate refuses R1 before any download. The closing policy puts them back |

**Anchor sequence 17**, version 1.16.0, pins 1.5.7 and lists 1.5.6 as superseded. **Verifier 1.14.0 is unchanged**: `36213249fe21d97f0fc1e57d57e10342f262038cc78e184c7e613fb97c14428d`. Rule A, gates, workflows, recipe, triage, official records and locator are unchanged.

## 2. Confirmations, 2026-12-23 21:22Z to 21:26Z [M]

| Item | Result |
|---|---|
| Integration of PR #73 | merged by the owner as `2d5066a`; tree equal to the reviewed head `2e4d980`; `main` CI 51441102859 green |
| `main` now | policy 1.5.6, approvals disabled, no grant; no active run of `candidate` |
| **Snapshot** | the official list still names the one built today at 06:20:21Z, the same as in windows A to C. No newer one exists, so the locator does not change |
| Integrity | downloaded again: 241,386,685 bytes, no redirect, SHA-256 `f5ff66784f60a71d5f4137e0f2cbb8b8e53798a3ccbe85f587c7d8de7c7a4b77`, equal to the official list and to the locator. One file inside; its own build time and version (6.1.11) match. Copy deleted afterwards |
| **Age** | **counted from the build, not from the download.** At 21:22Z the snapshot was 15 h old. The 24 h end at 2026-12-24T06:20:21Z, 21 s after the grants. A test ties the grants to the build time |
| Official records | read again at CVE and NVD: same severities (Low, Medium, High), no exploitation. The committed ones are valid until 2026-12-30T14:16:37Z |
| Exploited list (KEV) | version 2026.12.23: none of the CVEs evaluated |
| Supplier's advisories | 32, as in doc 92 |
| Environments | owner's review required, no self-review, no bypass for administrators |

### Do the records and the triage apply to version 3?

The findings belong to the **base image**, which does not change: same digest and same signed list of packages. What had to be checked again is each reason why the probe does not reach the vulnerable code.

| Reason in the triage | Version 3 |
|---|---|
| expat (CVE-2026-137992, -141595, -141596, -154165): no XML is parsed | no new import; `pyexpat` and the `xml` modules are not loaded (tested on version 3) |
| glibc (CVE-2026-5435): no DNS answer is printed | still no name resolution; network code unchanged |
| libstdc++ (CVE-2026-125709, -115456): no C++ code writes files or parses numbers | the new calls go from Python to the kernel: open, file status, read link, delete, process number. No C++ extension |

So the seven evaluations stay valid, with their dates; **none was renewed**. SG1 will judge the new image again, with the same rules. The pass of window C is not used.

## 3. What the campaign is bound to

The reviewed head is the last commit of this pull request; the merge must have the same tree; the dispatch authorization names the merge commit; and nothing else is merged before the closing. The gate files are verified by the anchor (GATE-PIN).

| File | SHA-256 | Against window C |
|---|---|---|
| `candidates/probe-b2/probe.py` | `e0acb51f673001f8238a8b5f7accdf540ac085adf12092436bcc6e77eae78030` | **changed** |
| `candidates/probe-b2/inventory.json` | `4bebd29c778bdc2d192e61ca3976b59228c8dc5ab87941ef7f5ddf731216611d` | **changed** |
| `tools/evidence/probe_check.py` | `a8f2aae7db1352a3257000289f2699a0005c13f86cb226b577d5211451f98a7b` | **changed** |
| `candidates/probe-b2/Dockerfile` | `6af6e1df7c01078850e34a8e02b76dadda6e6f571d029897ac226b4dc52c7506` | same |
| `security/candidates/probe-b2.triage.json` | `da3892bca76fbeb7fcd3ca74d0d4261570df448a5b7e24a3b49d22bffd8ed79c` | same |
| `tools/security/gate/producers.py` | `355354bddd15d081582d234efeca9f77e3ae7e079dc257979b21778d1ab2a71a` | same |

- The policy authorizes the build by the hash of the Dockerfile, which did not change. The inventory names version 3 by its hash, and SG2 compares it with the image.
- **The image ID must be new.** Approvals are bound to it, so none given for version 2 can serve.

### Nothing of version 2 counts for version 3

- All of GP.1 to GP.4, IS.1 to IS.11 and V2.5 are run and judged again.
- The checker refuses the output of version 2: a test gives it the files of doc 93, and not one criterion is taken over.
- The evidence of doc 93 and its **partial** classification are kept as they are.

## 4. Time limits

| Limit | UTC | Brasília |
|---|---|---|
| Grants begin; without the merge they have no effect | 2026-12-23 21:45 | 2026-12-23 18:45 |
| Recommended latest merge [E] | 2026-12-23 23:30 | 2026-12-23 20:30 |
| Recommended latest dispatch [E] | 2026-12-24 00:00 | 2026-12-23 21:00 |
| **Last approval or start of any job** (a job may take 4 h) | **2026-12-24 02:20** | **2026-12-23 23:20** |
| **End of the grants** | **2026-12-24 06:20** | **2026-12-24 03:20** |
| Official records expire | 2026-12-30 14:16 | 2026-12-30 11:16 |

**Is the margin enough?** Yes, if the dispatch is made by 00:00Z:

| Part | Time |
|---|---|
| Window C, dispatch to the end of attempt 1, two approvals included | 6 min [M] |
| Window B, seven jobs in two runs | 33 min [M] |
| Longest job so far | 104 s [M] |
| Window C, stop to the merge of the closing | 8 min [M] |
| This campaign, four approvals with reviews between them | about 1 h [E] |
| Left from 00:00Z to the last start | 2 h 20 min |
| Closing, after the last job | about 30 min [E]; the grants end by themselves at 06:20Z in any case |

**If the window ends first, it is not renewed.** If this pull request is not merged in time, it is closed without merge.

## 5. The campaign: one run, four approvals

Only `probe-b2`. The bot dispatches and requests the re-runs, each after the owner's authorization; the owner approves. Before each approval the agent gives run ID, attempt, environment, purpose, the exact comment and the time left.

| Approval | Job | Environment | Comment | Must happen |
|---|---|---|---|---|
| **1** | `build`, attempt 1 | `gcp-candidate-build` | `build probe-b2 run <run> attempt 1` | GP.1, GP.2; SG0 to SG3 pass; new image ID published |
| **2** | `execute`, attempt 1 | `gcp-candidate` | `approve <image ID> run <run> attempt 1` | GP.1 to GP.4; the probe runs; **IS.1 to IS.11** |
| **3** | `execute`, attempt 2 | `gcp-candidate` | **the comment of attempt 1 again**, on purpose | refused with `approval_not_bound`, before any build; no `container-command.json` |
| **4** | `execute`, attempt 3 | `gcp-candidate` | `approve <image ID> run <run> attempt 3` | the probe runs; IS.1 to IS.11 again, with the same lines; **V2.5 decided** |

**V2.5** is judged as in doc 92 §5, with the raw listing of approvals saved before each re-run, before the new approval and after it. V2.3 stays not passed.

**After approvals 2 and 4** the files are downloaded, compared with GitHub's digest and checked with `probe_check.py`; after approval 4, with `--compare`.

**The name of the evidence file** is still accepted only once per run (doc 92 §5) [H]. The recommendation is the same: after attempt 1's file is saved in two copies and every check passes, the bot deletes that one file from GitHub, before attempt 3.
The authorization given for window C was for that campaign and was not used; **this one needs its own**. Without it, IS.10 is recorded as not shown for attempt 3.

## 6. When to stop

At once, without a retry, a re-run or a change of criteria, in every case of doc 92 §6, with the hashes of §3 above, and also if:

- the image ID is the one of version 2, `sha256:6d5d48c6fea112fa2b65b349928b378da0a2d43072a8927356940d03d497b32b`;
- the probe does not declare version 3;
- 02:20Z passes with an approval still to give.

The result is recorded as it came. To stop a job that is waiting, the owner rejects it; one that is running, the owner cancels it.

## 7. Closing

1. At the end or at the first stop, the agent saves the evidence and prepares the closing draft PR at once: approvals disabled, no grant, R1's three entries back, **anchor 18**, sanitized evidence, results, effort and cost.
2. The owner merges. Until then no dispatch and nothing else merged.
3. If the closing is late, from 06:20Z every run is refused before any download or build. Going back to sequence 16 or earlier is refused.

**If this window is lost:** the next snapshot is expected at about 06:20Z on 2026-12-24 [H] and should contain advisories that need new triage entries (doc 92 §7).

## 8. What remains uncertain

- IS.7 of version 3 has never run in Docker. In the read-only parts of `/proc` the second question is expected to give `EROFS` [H]. Another answer makes it inconclusive, and the campaign stops.
- The snapshot may stop being available; there is no fallback.
- Re-running one job of a run that succeeded was not yet tried here.

## 9. Tests

New `tests/test_policy_1_5_7.py`, 14 tests: the ten of window C, on this policy, and four on what version 3 changes. The tests of 1.5.6 run on it rebuilt from the committed file. Anchors 10 to 16 equal the merged ones. Deliberate defects in the policy, anchor, locator, probe, inventory, recipe, checker, R1 specification and this document: 34 of 34 caught, with a passing control [M].
