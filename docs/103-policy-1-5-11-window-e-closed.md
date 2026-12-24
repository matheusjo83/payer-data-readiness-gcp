# 103. Policy 1.5.11 and anchor sequence 23: campaign of probe version 4 passed, window E closed

Status: **draft PR; the window closes with the owner's merge**. Prepared at the end of the campaign, as the owner authorized on 2026-12-24 (doc 05, "Campaign of window E"), from `main` `71ddf7f`. **All criteria were met**, in one run, with two approvals and no re-run. **R1 stays blocked.**

Labels: [M] measured or read; [E] estimate; [H] hypothesis.

## 1. What happened

One run of `candidate`, 51575778068, attempt 1, for `probe-b2`, on commit `71ddf7f`. Times in UTC, 2026-12-24; Brasília is 3 h earlier.

| Moment | Event |
|---|---|
| 11:14:33 | PR #81 merged; tree equal to the reviewed head `6f7c2c4`; `main` CI 51573242019 green |
| 11:15 | checked again: hashes of doc 102 §4, snapshot still the official one, triages valid, no newer package or base, none of the nine CVEs behind the triaged findings in KEV, no active run |
| 11:30:27 | the only dispatch, after the start of the grants (11:30:00) |
| 11:31:49 to 11:33:05 | approval 1, `build`: success; new image `sha256:fb2ee68b…` |
| 11:33 | text for the approver compared with doc 99 §4: **equal in every character**, apart from the digests. 15 of 15 checks correct |
| 11:34:00 to 11:35:47 | approval 2, `execute`: **all criteria applied** |

Run 51575778068 is never re-run.

## 2. Results

| Criterion | Result | Seen |
|---|---|---|
| **GP.1**, order | **passed**, both jobs | the pin step ended before any download or build |
| **GP.2**, identity | **passed**, both jobs | 16 pinned files as the anchor requires; commit `71ddf7f` |
| **GP.3**, SG4 | **passed** | accepted the approval for this image, run and attempt |
| **GP.4**, cleanup | **passed**, both jobs | ran after the pin step |
| **IS.1 to IS.11** | **applied** | as in window D: user 10001, no capability, read-only root, only three writable folders, no network, 512 processes, 4 GB, no swap. Six variables, no proxy |
| **HC.1** | **applied** | in 10 s, no mark and no other process. The same command, started by hand, left its mark |
| **HC.2** | **applied** | health check declared once a second, shown as DISABLED, and `--no-healthcheck` in the command executed |
| **EV.1** | **applied** | `PDR_PROBE_NOTE` named, its value hidden; the value is in no published file or log |
| **EV.2** | **applied** | `PATH`, `SSL_CERT_FILE` and `TZ` shown exactly |

This is the first run in operation of verifiers 1.15.0 and 1.16.0 together (docs 97 and 98).

The two jobs gave the same artifact. The hashes of the scans and of the SG1 result differ between them, as in earlier campaigns; the cause is not established.

### How far this goes

- **Health check:** declared, works, was disabled by the option and was not seen running. It does not show that Docker would have run the check without the option (doc 100 §4).
- **Shown** for this container on that GitHub machine. For other candidates with the same driver it is an inference.
- **Not shown:** absence of flaws in Docker or the kernel; refusal of an altered gate on GitHub (offline evidence only); anything about R1.
- **The scanner's list is not published by the workflow.** SG1 passed, so nothing outside the triage blocked. Whether the scanner reported the two SQLite findings, and under which package name, was not seen [H].
- V2.5 was not repeated: it passed in window D. **V2.3 stays not passed.**

## 3. The two temporary triages are gone

The entries of CVE-2026-154739 and CVE-2026-154740 and their four official records are removed. The triage file is again, byte for byte, the one before window E. From this merge both findings **block again**, and a test checks it.

- What was used is kept as a record, not in force: [triage-of-the-window.json](evidence/probe-v4-campaign/triage-of-the-window.json). The official records stay in the history, at `71ddf7f`.
- **For R1 or any new window** they would have to be assessed again, for that candidate.

## 4. What closes

**Policy 1.5.11**, `0b24a3a08ecd78414ac7e3e84c443ae79c9ffe848dcec4fb6dddfc30a12ae0ff`: approvals disabled, no grant, R1's three declarative entries back. Except for the texts it equals 1.5.9; a test checks it. **Anchor sequence 23**, version 1.22.0, pins it and lists
1.5.10 as superseded. Verifier 1.16.0, rule A, gates, workflows, recipe, probe and checker are unchanged. The locator keeps the snapshot of 2026-12-24, which is of no use without a grant.

**Until the merge the window is still open**, to 2026-12-24T15:00Z (12:00 in Brasília). No run is active, and none starts without a dispatch and the owner's approval. After the merge every run is refused before a download or a build. Going back to 1.5.10 or to
sequence 22 is refused.

## 5. Global progress

By the rules of doc 82 §8: **44.8, about 45%, unchanged**. GP.1 to GP.4 already counted, and the IS, HC and EV criteria are not items of the metric. What is left in stage E: V3.2 to V3.7, which need R1, and V2.3, not passed.

## 6. Effort and cost

| Item | Value |
|---|---|
| Campaign, dispatch to the end of the last job | 11:30:27Z to 11:35:47Z, 5 min 20 s, waits included [M] |
| Runner time | 183 s in 2 jobs [M] |
| Owner's time | not recorded |
| GCP | no operation; USD 0 |
| GitHub | public repository, standard runners; USD 0 expected, no invoice read [E] |

## 7. Tests

New `tests/test_policy_1_5_11.py`, 16 tests: inert state, equality with 1.5.9, every scanner action and a run refused; no trace of the two triages in what the gate reads, and both findings block again; evidence intact, the outside check repeated on it, and altered files, another run and another attempt noticed.
The tests of 1.5.10 run on it rebuilt from the committed file. Anchor 22 is rebuilt with the merged content.

Full suite: **2,067 tests**, no failure, 8 skipped, 1 expected failure [M]. Deliberate defects in the policy, the anchor, the triage and the evidence: **24 of 24 caught**, with a passing control [M]; one escaped at first (the comment in the intermediate listing), and the test was completed.

## 8. Next, each with its own authorization

1. Merge of this pull request, by 14:45Z (11:45 in Brasília), because it closes the window.
2. **R1 stays blocked.** It waits for the direction of DuckDB (docs 83 and 84), the build record of ADR 0020 and its own triage.
3. Proposal, not started: let the workflow publish the list of findings of SG1, without the scan files, so that a triage can be checked against what the scanner really reported. It changes the gate and the workflow.
