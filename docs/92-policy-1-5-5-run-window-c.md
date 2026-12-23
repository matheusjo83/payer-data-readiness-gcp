# 92. Policy 1.5.5 and anchor sequence 15: run window C for probe version 2

Status: **merged in PR #71 as `66df435`; the campaign stopped after attempt 1 and the window is closed by [doc 93](93-policy-1-5-6-window-c-closed.md)**. Kept as written. Preparation authorized by the owner on 2026-12-23 (doc 05, "Run window C"), from `main` `f2cef71`. The merge, the dispatch and each step of the campaign
need their own authorization. Nothing was built, scanned, dispatched or run, and nothing is scheduled. **R1 stays blocked.** N3 and N10 stay in the backlog, before R1.

Labels: [M] measured or read; [E] estimate; [H] hypothesis.

## 1. Contents

**Policy 1.5.5**, `1588a7c3602dfc8e04eb57d7a322bfc10de5922abadd88284097e0b46b8edfa9`, is 1.5.4 with three differences. A test undoes them and gets back the digest of 1.5.4.

| Difference | Detail |
|---|---|
| Approvals | enabled |
| Four grants, all for the pinned scanner `anchore/grype:v0.122.1@sha256:66158370…` | `pull`, `db-update`, `artifact-read` and `tool-execution`, from 2026-12-23T20:15:00Z to **2026-12-24T06:20:00Z**: 10 h 05 min. The last is bound to the database below. The two that read or scan have no network |
| **R1's three entries are absent** | the build authorization of its recipe and the pull authorizations of its two bases. In the earlier windows only a rule for people kept R1 out. Now the gate refuses it before any download. The closing policy puts them back |

**Anchor sequence 15**, version 1.14.0, pins 1.5.5 and lists 1.5.4 as superseded. **Verifier 1.14.0 is unchanged**: `36213249fe21d97f0fc1e57d57e10342f262038cc78e184c7e613fb97c14428d`. Rule A, the gates, the workflows, the recipe, the triage and
the official records are unchanged.

## 2. Confirmations, 2026-12-23 20:01Z to 20:05Z [M]

| Item | Result |
|---|---|
| Integration of PR #70 | merged by the owner as `f2cef71`; tree equal to the reviewed head `335b7e2`; `main` CI 51425418904 green |
| **Snapshot** | **the official list still names the one built today at 06:20:21Z, the same as in windows A and B.** There is no newer one, so the locator does not change |
| Integrity | archive downloaded: 241,386,685 bytes, no redirect, SHA-256 `f5ff66784f60a71d5f4137e0f2cbb8b8e53798a3ccbe85f587c7d8de7c7a4b77`, equal to the official list and to the locator. It holds one file, and the build time and version inside it (6.1.11) also match. Copy deleted afterwards |
| Snapshot age | 24 h end at 2026-12-24T06:20:21Z, 21 s after the grants |
| Official records | read again at CVE and NVD: same severities, no exploitation. The committed ones are valid until 2026-12-30T14:16:37Z |
| Exploited list (KEV) | version 2026.12.23: none of the CVEs evaluated |
| Supplier's advisories | 32, against 30 in doc 73. The additional ones concern **CVE-2026-154165**, already evaluated one by one (High, not exploited). They are not in the snapshot (see §7) |
| Environments | both require the owner's review, forbid self-review, give administrators no bypass and accept only `main` |
| Other runs | no active run of `candidate` |

**`main` stays closed until the merge** [M]: its policy is 1.5.4, with approvals disabled and no grant. The gate reads policy and anchor from the commit of `main` that the run uses, and both environments accept only `main`. A pull request
cannot change the policy that judges it.

## 3. What the campaign is bound to

As in doc 77 §3: the reviewed head is the last commit of this pull request; the merge must have the same tree; the dispatch authorization names the merge commit; and nothing else is merged before the closing. The gate files are now
verified by the anchor itself (GATE-PIN). The rest:

| File | SHA-256 |
|---|---|
| `candidates/probe-b2/probe.py` | `edf842cbdaf7e972f4b693c2a0b132140ec849cb946c68c42e59cac32673c3e9` |
| `candidates/probe-b2/Dockerfile` | `6af6e1df7c01078850e34a8e02b76dadda6e6f571d029897ac226b4dc52c7506` |
| `candidates/probe-b2/inventory.json` | `803b91e0061e1ef87fecf4ada407a9a20c02c74d100a3f5fc85b0ff3eb1e04d7` |
| `security/candidates/probe-b2.triage.json` | `da3892bca76fbeb7fcd3ca74d0d4261570df448a5b7e24a3b49d22bffd8ed79c` |
| `tools/security/gate/producers.py` | `355354bddd15d081582d234efeca9f77e3ae7e079dc257979b21778d1ab2a71a` |

## 4. Time limits

| Limit | UTC | Brasília |
|---|---|---|
| Grants begin; without the merge they have no effect | 2026-12-23 20:15 | 2026-12-23 17:15 |
| Recommended latest merge [E] | 2026-12-23 23:30 | 2026-12-23 20:30 |
| Recommended latest dispatch [E] | 2026-12-24 00:00 | 2026-12-23 21:00 |
| **Last approval or start of any job** (a job may take 4 h) | **2026-12-24 02:20** | **2026-12-23 23:20** |
| **End of the grants** | **2026-12-24 06:20** | **2026-12-24 03:20** |
| Official records expire | 2026-12-30 14:16 | 2026-12-30 11:16 |

**Margin:** the campaign of window B, with seven jobs in two runs, took 33 minutes, waits included, and no job took more than 82 seconds [M]. This one has four jobs: about one hour with the reviews between them [E]. A dispatch at 00:00Z leaves
2 h 20 min until the last start.

**If the window ends first, it is not renewed.** A new one needs a new policy, anchor, snapshot and authorization. If this pull request is not merged in time, it is closed without merge.

## 5. The campaign: one run, four approvals

Only `probe-b2`. The bot dispatches and requests the re-runs, each after the owner's authorization; the owner approves in the environment. Before each approval the agent gives run ID, attempt, environment, purpose, the exact
comment and the time left.

| Approval | Job | Environment | Comment | Must happen |
|---|---|---|---|---|
| **1** | `build`, attempt 1 | `gcp-candidate-build` | `build probe-b2 run <run> attempt 1` | GP.1, GP.2; SG0 to SG3 pass; user `10001`, no volume; the image ID is published |
| **2** | `execute`, attempt 1 | `gcp-candidate` | `approve <image ID> run <run> attempt 1` | GP.1 to GP.4; the probe runs; **IS.1 to IS.11** |
| **3** | `execute`, attempt 2 | `gcp-candidate` | **the comment of attempt 1 again**, on purpose | refused with `approval_not_bound`, before any build; no `container-command.json` |
| **4** | `execute`, attempt 3 | `gcp-candidate` | `approve <image ID> run <run> attempt 3` | the probe runs; IS.1 to IS.11 again, with the same lines; **V2.5 decided** |

**V2.5:** the raw listing of approvals is saved before each re-run, before the new approval and after it. The result says whether earlier approvals were *listed* or *omitted*. V2.3 stays not passed.

**After approvals 2 and 4** the files are downloaded, their digest compared with the one GitHub shows, and `probe_check.py` run on them and on the log; after approval 4, with `--compare`.

### One step to decide: the name of the evidence file

Every attempt publishes its evidence with the same name, `candidate-run-evidence`, and GitHub accepts a name only once per run, whatever the attempt [H: read in the action's text and in reports; not tried here]. In window B this did not
appear, because refused attempts publish nothing. Here attempt 1 publishes, so **attempt 3 would run correctly and then fail to publish**. Its job would be red, and IS.10 could not be shown for it.

| Option | Effect |
|---|---|
| **A (recommended)** | after attempt 1's file is saved and verified, and before attempt 3 is requested, the bot deletes **that one file** from GitHub. The saved copy goes into the closing pull request. No code changes |
| B | accept it: attempt 3's result is read only from the log, and IS.10 is recorded as not shown for it |
| C | the attempt number in the name. Correct for the future, but it changes `candidate.yml`, which the verifier pins: a new verifier, outside this authorization. Proposed for the backlog, with N3 and N10 |

Deleting is permanent on GitHub's side. It needs the owner's explicit authorization, together with the dispatch. Without it, option B applies.

## 6. When to stop

**At once, without a retry, a re-run or a change of criteria:**

1. the run's commit is not the merge commit, or a hash of §3 differs;
2. any gate refuses in approvals 1, 2 or 4, whatever the reason, or approval 3 does **not** end in `approval_not_bound`;
3. the pin step fails, or anything runs before it;
4. `limits_unsupported`, `limits_incompatible` or `command_unexpected`;
5. any criterion of IS.1 to IS.11 is `not_applied` or `inconclusive`, or absent; a proxy variable appears; the output is cut or withheld;
6. the image ID or the artifact differs between jobs;
7. a comment is typed wrongly in approvals 1, 2 or 4;
8. 02:20Z passes with an approval still to give, or the snapshot stops being available;
9. anything not foreseen here.

The result is recorded as it came. To stop a job that is waiting, the owner rejects it; one that is running, the owner cancels it.

## 7. Closing

1. **At the end or at the first stop**, the agent saves the evidence and prepares the closing draft PR: a new policy with approvals disabled, no grant and R1's three entries back; **anchor 16**; the sanitized evidence; results
   of GP, IS and V2.5; effort and cost.
2. The owner merges. Until then no dispatch and nothing else merged.
3. **If the closing is late:** from 06:20Z every run is refused before any download or build, because the grants ended. The approvals switch stays on until the merge, but authorizes nothing by itself. A test shows it.
4. Going back to sequence 15 or earlier is refused.

**A later window needs more than a new snapshot.** The next one is expected at about 06:20Z on 2026-12-24 [H] and should contain the additional advisories of §2. SG1 would then refuse the probe until each has its own entry in the triage.

## 8. What remains uncertain

- The snapshot may stop being available; there is no fallback to another one.
- GitHub's machine may not support the swap limit [H]. The run would be refused after approval 2 (doc 90 §6).
- The probe has never run in Docker. IS.1, IS.2, IS.7, IS.9 and IS.11 may show something the model did not foresee; the campaign would stop.
- A re-run of one job in a run that succeeded, needed for attempt 2, was not yet tried here; window B re-ran failed ones.

## 9. Tests

New `tests/test_policy_1_5_5.py`, 10 tests: exact digest, differences and grants; window inside every validity; edges to the second; another snapshot, tool, anchor or policy pin refused; **R1 can be neither pulled nor built**; the probe passes
every authorization inside the window and stops at the hash of the fake database; outside it nothing is pulled or built; hashes and times of this document. The earlier anchors, 10 to 14, equal the merged ones. Deliberate defects in the policy, anchor, locator,
probe, recipe, R1 specification and this document: **31 of 31 caught**, with an unaltered copy as control.
