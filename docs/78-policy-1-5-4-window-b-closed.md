# 78. Policy 1.5.4 and anchor sequence 10: probe campaign finished, run window B closed

Status: **closing change; it takes effect only with the owner's merge**. Authorized by the owner on 2026-12-23 (doc 05, "Second run and
closing of window B"), from `main` `f0a2ed4`. No rerun, new dispatch, gate change or GCP operation.

## 1. Result

**The approval path worked on GitHub, with one criterion not passed: V2.3.** Synthetic candidate `probe-b2`, commit `f0a2ed4`, two runs,
seven approvals by the owner. The image ran once, only with the exact approval. Evidence:
[probe-b2-campaign](evidence/probe-b2-campaign/README.md).

| Run / attempt | Comment used for `gcp-candidate` | Result [M] |
|---|---|---|
| 51365456453 / 1 | right run and attempt, another image ID (zeros) | `approval_not_bound` |
| 51365456453 / 2 | another text, not the one supplied | `approval_not_bound` |
| 51365456453 / 3 | the image's ID, but attempt 1 | `approval_not_bound` |
| 51365456453 / 4 | exact | **rebuilt, verified and executed** |
| 51371076332 / 1 | the one that released run 51365456453, attempt 4 | `approval_not_bound` |

The four refusals came before the rebuild: the message says so, the logs have no Docker command, and no run evidence was written.

## 2. Criteria of doc 57 (unchanged)

| # | Result | Basis |
|---|---|---|
| V1.1 | passed | the `execute` job read the listing with its own token; without it, attempt 4 is refused |
| V1.2 | passed | approver, ID, environment and state as required |
| V1.3 | passed | comment equal, byte for byte |
| V1.4 | passed, with a limit | the build approval is a separate entry (attempt 1 and second run). That it is not counted rests on the code: with both entries present, the job was refused for the comment as well |
| V1.5 | passed | attempt 1 |
| V2.1 | passed | attempts 2, 3 and 4 each waited for a new approval; the build was not re-run |
| V2.2 | passed in attempt 3 | attempt 2 did not test it, because another text was typed |
| **V2.3** | **not passed** | §3 |
| V2.4 | passed | the approvals of the first run never appeared in the listing of the second (§4) |

## 3. V2.3: what the API did

The criterion expects the listing of attempt 2 to show the entry of attempt 1 too, and the gate to ignore it. Instead, after each re-run
the listing came back empty (HTTP 200, `[]`), and after each approval it showed only that attempt's entry.

- So the gate never had an older entry to ignore on GitHub. That behaviour is tested offline only.
- We found no GitHub statement of this behaviour, so nothing may rely on it. The binding by comment stays necessary.
- The criterion is not changed, and the test is not declared passed. What to do with it is the owner's decision.

## 4. V2.4: two separate observations

1. **Absence in the API.** The listing of the second run was empty before its first approval, and later held only its own two entries.
   This alone meets the criterion.
2. **Refusal of the reused comment.** The comment that had released the first run was refused in the second. It differs from the required one
   in **both** the run (51365456453, not 51371076332) and the attempt (4, not 1). The refusal is therefore not attributed to the run alone.

## 5. Identity and gates

- The first build, the rebuild of attempt 4 and the second build, in three separate jobs, gave the same image ID
  (`sha256:2cc7e751…`), artifact digest (`136ca465…`), SBOM, provenance, SG2 and SG3 results.
- SG1, SG2 and SG3 passed in the three. SG0 does not apply. SG4 and SG5 passed in attempt 4.
- **Inconclusive:** the hashes of the two scans and of the SG1 result differ among the three. The scan files are not published, so the
  cause was not established, and none is attributed.
- V3 (doc 57) was not part of this plan and is not declared validated.

## 6. Limits of the probe's own checks

The probe reported `non_root`, `image_not_writable` and `no_network` as true. That is weaker than it looks:

- `no_network` accepts any connection error within 2 s to an address that never answers. It could pass with a network.
- `image_not_writable` could pass from file ownership alone, without `--read-only`.
- Dropped capabilities, `no-new-privileges` and the process and memory limits are not checked by the probe.

The isolation rests on the fixed options of `candidate_run.py` in the run's commit: `--network=none`, `--read-only`, `--cap-drop=ALL`,
`--security-opt=no-new-privileges`. No negative control was run. The probe is synthetic: this says nothing about R1.

## 7. What closes

**Policy 1.5.4** (`ca8f4ebdf8fa994f43b8b87b97800a48f6dea82b1b1faa3732598192a6d82da4`) is 1.5.3 with approvals disabled and the four grants
removed. Except for the texts, it equals 1.5.2; a test checks it. **Anchor sequence 10** (version 1.9.0) pins it and lists 1.5.3 as
superseded. Verifier 1.10.0, gates, workflows, recipe, triage and database locator are unchanged.

Until the merge the window is still open, to 2026-12-24T06:20:00Z. No run is active, and none starts without a dispatch and an approval
by the owner. After the merge, any run is refused before a pull or a build. Going back to 1.5.3 or to sequence 9 is refused.

## 8. Effort and cost

| Item | Value |
|---|---|
| Campaign of window B, first dispatch to last result | 15:12:05Z to 15:44:55Z, 33 min, waits included [M] |
| Runner time, window B | 255 s in 7 jobs [M] |
| Runner time, all five runs of the day | 305 s in 10 jobs [M] |
| Owner's time | not recorded |
| GCP | no operation; USD 0 |
| GitHub | public repository, standard runners; USD 0 expected, no invoice read [E] |

## 9. Tests

New `tests/test_policy_1_5_4.py` (8): inert state, equality with 1.5.2, refusal of every scanner action and of a run, a record of the
window no longer executable; published evidence intact, and the recorded listings replayed through the gate's own check give the recorded
decisions. The 1.5.3 tests run on 1.5.3 rebuilt from the committed file. The check that tied the 13 modules of doc 77 §3 to the tree ended
with the window; that list is now a record, and GATE-PIN is what replaces it. 15 deliberate defects in the policy, the
anchor, the evidence and the comment check: all caught [M].

## 10. Next

- Owner: merge, then decide on V2.3.
- **R1 stays blocked.** GATE-PIN and CI-CRYPTO (doc 04) come first, each with its own authorization.
