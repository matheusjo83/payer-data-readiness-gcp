# 93. Policy 1.5.6 and anchor sequence 16: campaign of probe version 2 stopped at IS.7, window C closed

Status: **merged in PR #72 as `05962c3`; window closed**. N11 is corrected offline in [doc 94](94-probe-version-3-is7.md). Kept as written. Prepared at once after the stop, as the owner authorized on 2026-12-23 (doc 05, "Campaign of window C"), from `main` `66df435`. **The campaign did not pass.** No retry, re-run or deletion was made. **R1 stays blocked.**

Labels: [M] measured or read; [E] estimate.

## 1. What happened

One run of `candidate`, 51436099481, for `probe-b2`, on commit `66df435`. Times in UTC.

| Moment | Event |
|---|---|
| 20:53:22 | PR #71 merged; tree equal to the reviewed head `028c48f`; `main` CI 51435669914 green |
| 20:55:41 | the only dispatch |
| 20:57:30 to 20:58:39 | approval 1, `build`: **success** |
| 20:59:45 to 21:01:29 | approval 2, `execute`, attempt 1: the container ran; the probe ended with code 11, **inconclusive** |
| 21:01:33 | result read; **campaign stopped** (doc 92 §6, item 5) |

Approvals 3 and 4 were not requested. Run 51436099481 is never re-run.

## 2. Results

| Criterion | Result | Seen |
|---|---|---|
| GP.1, order | met in both jobs | the pin step ended before any download or build |
| GP.2, identity | met in both jobs | 15 pinned files as the anchor requires; commit `66df435` |
| GP.3, SG4 | met in attempt 1 | the approval for this image, run and attempt was accepted |
| GP.4, cleanup | met in both jobs | ran after the pin step |
| IS.1, user and group | applied | 10001 in all; changing to 0: `EPERM` |
| IS.2, privileges | applied | no capability, `NoNewPrivs` 1, seccomp 2 |
| IS.3, IS.4, IS.5, temporary area | applied | options, nothing executes (`EACCES`, `EPERM`), full at exactly 64 MB (`ENOSPC`) |
| IS.6, read-only system | applied | `EROFS` in the five folders |
| **IS.7, no other writable place** | **inconclusive** | creating a file in `/proc` gave `ENOENT`, an error the probe did not foresee |
| IS.8, network | applied | only `lo`, no route, `ENETUNREACH` at once in the three attempts |
| IS.9, limits | applied | 512 processes, 4 GB, no swap; the 511th process refused. **The machine supports the swap limit** (N6) |
| IS.10, command and output | applied | command, files and log agree (N1, N7) |
| IS.11, variables | applied | four names, no proxy; the detector saw the planted ones (N9) |
| Same lines in two executions | **not assessed** | there was only one |
| **V2.5** | **pending** | it needed attempts 2 and 3 |

**How to read it:** ten of the eleven criteria were met in one execution. The plan asked for all, twice. So the operational proof of the isolation is **partial**, and no criterion is declared validated by the campaign. V2.3 stays not passed.

The rebuild gave the same image ID, `sha256:6d5d48c6…`, and artifact. The hashes of the two scans and of the SG1 result differ between the jobs, as in window B; the cause is still not established.

## 3. Why IS.7 was inconclusive

**It is a defect of the probe, not a sign of missing isolation.** For each mounted folder, IS.7 accepts three refusals: `EROFS`, `EACCES` and `EPERM`. The kernel refuses new files in the root of `/proc` with a fourth one, `ENOENT`. An ordinary user gets the
same on the owner's machine, outside any container [M].

- The probe acted as designed: an unknown error is not proof, so it did not pass.
- **The offline tests should have caught it.** The model of the container assumed `EACCES` in `/proc`, and the tests on the real kernel covered IS.4, IS.5, IS.6 and IS.8, but not IS.7.
- IS.7 stops at the first unexpected error. The other mounted folders after `/proc` were therefore **not** examined in this run.

The criterion is not changed after the fact, and the result stays.

**Proposed correction, not implemented (N11):**

1. accept `ENOENT` only for a folder of type `proc`, where the kernel has no operation to create files, and only if the folder itself can be read;
2. examine all folders before concluding, and list every unexpected error;
3. test IS.7 on the real kernel for each type of kernel file system.

It changes `probe.py`, the inventory and doc 89, so it needs a new authorization, and then a new window.

## 4. Evidence and deletion

- [Published files](evidence/probe-v2-campaign/README.md), with their hashes. A test repeats the outside check on them.
- The log, the approval listings and GitHub's answers are kept whole in two local copies, 25 files each, verified.
- **No artifact was deleted.** The authorization depended on every check passing and served attempt 3, which did not happen. Both artifacts stay on GitHub until 2026-12-30.

| Artifact | ID | SHA-256, equal to GitHub's |
|---|---|---|
| `candidate-build-review` | 17705759901 | `58dcfa87c1a0c2bbfc6d0030ed29d3f105ad81cf0e0f769b437c7cc70414ef38` |
| `candidate-run-evidence` | 17707321703 | `8172029644643b7fc646cfb2c788576349a0043243cb17dad1a486851e3e0aec` |

## 5. What closes

**Policy 1.5.6**, `3a33f731247c17d062a8359ecd70fca37c85e960bfed128c7720570dfe5e563b`: approvals disabled, no grant, and R1's three declarative entries back. Except for the texts it equals 1.5.4; a test checks it. **Anchor sequence 16**, version 1.15.0,
pins it and lists 1.5.5 as superseded. Verifier 1.14.0, rule A, gates, workflows, recipe, probe, triage and locator are unchanged.

**Until the merge the window is still open**, to 2026-12-24T06:20Z (03:20 in Brasília). No run is active, and none starts without a dispatch and the owner's approval. After the merge every run is refused before a download or a build.
Going back to 1.5.5 or to sequence 15 is refused.

## 6. Effort and cost

| Item | Value |
|---|---|
| Campaign, dispatch to result | 20:55:41Z to 21:01:33Z, 6 min, waits included [M] |
| Runner time | 173 s in 2 jobs [M] |
| Owner's time | not recorded |
| GCP | no operation; USD 0 |
| GitHub | public repository, standard runners; USD 0 expected, no invoice read [E] |

## 7. Tests

New `tests/test_policy_1_5_6.py`, 10 tests: inert state, equality with 1.5.4, every scanner action and a run refused, a record of the window no longer executable; evidence intact, outside check repeated with the same result, altered result
noticed. The tests of 1.5.5 run on it rebuilt from the committed file. Anchors 10 to 15 equal the merged ones. Deliberate defects in the policy, the anchor and the evidence: 22 of 22 caught, with a passing control [M].

## 8. Next, each with its own authorization

1. Merge of this pull request, soon, because it closes the window.
2. Decision on N11, together with the name of the evidence file (doc 92 §5) if a workflow change is wanted.
3. Another window. The next snapshot will need new triage entries for CVE-2026-154165 (doc 92 §7), and the official records expire on 2026-12-30T14:16Z.
