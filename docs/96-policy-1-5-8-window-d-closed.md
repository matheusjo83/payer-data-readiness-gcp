# 96. Policy 1.5.8 and anchor sequence 18: campaign of probe version 3 passed, window D closed

Status: **merged in PR #75 as `e431cd4`**. Prepared at the end of the campaign, as the owner authorized on 2026-12-23 (doc 05, "Campaign of window D"), from `main` `070a449`. **All criteria were met.** No retry outside the plan. **R1 stays blocked.**

Labels: [M] measured or read; [E] estimate; [H] hypothesis.

## 1. What happened

One run of `candidate`, 51445449879, for `probe-b2`, on commit `070a449`. Times in UTC, 2026-12-23.

| Moment | Event |
|---|---|
| 21:30:24 | PR #74 merged; tree equal to the reviewed head `676548e`; `main` CI 51442647013 green |
| 21:45:21 | the only dispatch, after the start of the grants (21:45:00) |
| 21:47:38 to 21:49:20 | approval 1, `build`: success; new image `sha256:68982d5b…` |
| 21:50:00 to 21:51:41 | approval 2, `execute`, attempt 1: **IS.1 to IS.11 applied** |
| 21:52:14 | re-run of the `execute` job requested |
| 21:55:00 to 21:55:12 | approval 3, attempt 2, with the comment of attempt 1 on purpose: **refused, `approval_not_bound`**, before the rebuild; no container |
| 21:55:41 | evidence file of attempt 1 deleted from GitHub (§4) |
| 21:55:53 | second and last re-run requested |
| 21:56:41 to 21:57:52 | approval 4, attempt 3: **IS.1 to IS.11 applied, with the same 11 lines** |

Run 51445449879 is never re-run.

## 2. Results

| Criterion | Result | Seen |
|---|---|---|
| **GP.1**, order | **passed**, in the four jobs | the pin step ended before any download or build |
| **GP.2**, identity | **passed**, in the four jobs | 15 pinned files as the anchor requires; commit `070a449` |
| **GP.3**, SG4 | **passed**, attempts 1 and 3 | accepted the approval for this image, run and attempt; refused in attempt 2 |
| **GP.4**, cleanup | **passed**, in the four jobs | ran after the pin step |
| **IS.1 to IS.6** | **applied**, twice | user and group 10001, no capability, `noexec` and 64 MB area, `EROFS` in the five folders |
| **IS.7** | **applied**, twice | 25 places: 9 are files; of the 16 folders, only `/tmp`, `/dev/shm` and `/dev/mqueue` could be written |
| **IS.8, IS.9, IS.11** | **applied**, twice | no network; 512 processes, 4 GB, no swap; four variables, no proxy |
| **IS.10** | **applied**, twice | command, files and log agree |
| Same lines in both executions | **yes** | `probe_check.py --compare` |
| **V2.5** | **passed; case seen: omitted** | §3 |

**The hypothesis of doc 95 §8 was right:** in `/proc/bus`, `/proc/fs`, `/proc/irq` and `/proc/sys`, mounted read-only by Docker, creating gave `ENOENT` and the second question gave `EROFS`. In `/proc` it gave `EACCES`. Version 2 with only the
first idea of doc 93 would have stopped again.

The three jobs that built gave the same artifact. The hashes of the two scans and of the SG1 result differ between jobs, as before; the cause is not established.

### How far this goes

- **Shown:** Docker, on those GitHub machines, applied the options of the pinned driver to this container, twice.
- **By inference:** the same for other candidates, with the same driver. R1 should repeat the criteria if its image allows it (doc 89 §3).
- **Not shown:** absence of flaws in Docker or the kernel; refusals of an altered gate on GitHub (offline evidence only); anything about R1.
- **Nothing of version 2 was used.** Its evidence and **partial** classification stay as they are (doc 93). **V2.3 stays not passed.**

## 3. V2.5

Criterion of doc 79 §2. The listing of approvals was saved at nine moments, before each re-run, before each new approval and after it.

| Moment | Entries in the listing |
|---|---|
| Before the re-run of attempt 2 | 2, both of attempt 1 |
| Attempt 2, before the approval | **0** |
| Attempt 2, after the refusal | 1, with the comment of attempt 1, typed again |
| Before the re-run of attempt 3 | the same 1 |
| Attempt 3, before the approval | **0** |
| Attempt 3, after the execution | 1, naming the image, the run and attempt 3 |

(a) The listings were saved in time. (b) The earlier comment, typed again, was refused. (c) Only the entry that names the current image, run and attempt released the execution. So V2.5 passes. GitHub **omitted** the earlier approvals. The other case, *listed*, stays
offline evidence.

## 4. Deletion of one artifact

| Item | Value |
|---|---|
| Artifact | `candidate-run-evidence`, ID 17710681564, 3,487 bytes |
| Origin | run 51445449879, attempt 1, commit `070a449` |
| SHA-256 | `934aca55f42d2e3b771dbb7772ede7098752670c9db13cd857724d01b23b27e8`, equal to GitHub's |
| Checked just before | two local copies, integrity, metadata, IS.10 and the other ten criteria |
| Deleted | 2026-12-23T21:55:41Z by the bot; GitHub answers 404 since 21:55:51Z |

- Why: GitHub accepts the name only once per run [H]. After the deletion, attempt 3 published its file without a problem. Whether it would have failed otherwise was not tried.
- It was deleted after attempt 2, not before, so that nothing would be lost if the campaign had stopped there.
- The two other artifacts were not touched. The content of the deleted one is [published here](evidence/probe-v3-campaign/README.md), with the record of the deletion.

## 5. What closes

**Policy 1.5.8**, `c83a10ba5aac56c2fb450f8d4673b14010930709c65629d7febca5cad4f7c2be`: approvals disabled, no grant, R1's three declarative entries back. Except for the texts it equals 1.5.6; a test checks it. **Anchor sequence 18**, version 1.17.0,
pins it and lists 1.5.7 as superseded. Verifier 1.14.0, rule A, gates, workflows, recipe, probe, triage and locator are unchanged.

**Until the merge the window is still open**, to 2026-12-24T06:20Z (03:20 in Brasília). No run is active, and none starts without a dispatch and the owner's approval. After the merge every run is refused before a download or a build.
Going back to 1.5.7 or to sequence 17 is refused.

## 6. Global progress

By the rules of doc 82 §8, unchanged: in stage E, GP.1 to GP.4 and V2.5 are now done, so it goes from 8 to **13 of 20**, and from 4.0 to 6.5 points. The total goes from 42.3 to **44.8, about 45%**. Doc 85 had estimated 44%. The IS criteria are not items of the metric.
What is left in stage E: V3.2 to V3.7, which need R1, and V2.3, not passed.

## 7. Effort and cost

| Item | Value |
|---|---|
| Campaign, dispatch to the last result | 21:45:21Z to 21:57:57Z, 13 min, waits included [M] |
| Runner time | 286 s in 4 jobs [M] |
| Owner's time | not recorded |
| GCP | no operation; USD 0 |
| GitHub | public repository, standard runners; USD 0 expected, no invoice read [E] |

## 8. Tests

New `tests/test_policy_1_5_8.py`, 12 tests: inert state, equality with 1.5.6, every scanner action and a run refused; evidence intact; the outside check repeated on both executions; an altered output noticed; V2.5 decided again with the gate's own check on the
recorded listings. The tests of 1.5.7 run on it rebuilt from the committed file. Anchors 10 to 17 equal the merged ones. Deliberate defects in the policy, the anchor and the evidence: 25 of 25 caught, with a passing control [M].

## 9. Next, each with its own authorization

1. Merge of this pull request, soon, because it closes the window.
2. **Blockers before R1:** N3 (what the approver sees of the image) and N10 (slow sanitizer). Both change the verifier. With them, the attempt number in the name of the evidence file, which avoids deletions and needs a workflow change by the owner.
3. R1 also waits for the direction of DuckDB (docs 83 and 84) and for the build record of ADR 0020. It stays blocked.
