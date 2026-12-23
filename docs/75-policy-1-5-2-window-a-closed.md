# 75. Policy 1.5.2 and anchor sequence 8: run window A closed after the first stop

Status: **closing change; it takes effect only with the owner's merge**. Authorized by the owner on 2026-12-23 (doc 05,
"Closing of window A and device files"), from `main` `049391a`, as doc 74 §4 requires. No image download, build, scan, dispatch, rerun or
GCP operation. SG3 is not changed here.

## 1. Third attempt: unexpected failure

| Item | Value [M] |
|---|---|
| Run | 51358449678, attempt 1, `candidate`, `probe-b2`, commit `049391a` |
| Approval 1 | `gcp-candidate-build`, by `matheusjo83` (ID 139911423), comment `build probe-b2 run 51358449678 attempt 1` |
| Result | `build` failed after 18 s: `archive_invalid: pipeline: image archive: device or fifo in layer` |
| Not reached | the scans, the record, the second approval. `execute` was skipped; no artifact and no image ID |

- **This is not one of the planned refusals** of V1.5 or V2. **V1 and V2 remain not validated.**
- By the order of the code, the pinned pulls and the build passed. The log does not list each step.
- **Proved:** SG3 found, in a layer, a character device, a block device or a FIFO, and refuses all three.
- **Probable, not proved:** that they are the standard device files created by apko, the tool that builds the base. The log does
  not name the path, and the layers were not inspected.
- The incompatibility could have been found before the run. Doc 73 checked findings, signature and availability, but not the
  file types that SG3 refuses.
- The run is not to be rerun. The three runs of this campaign (51333499319, 51337340974 and 51358449678) all failed in `build`.

## 2. What closes

**Policy 1.5.2** (`27fde8116ea330758c9b1dbd8e4dc84249e94b3bf4b841574e176976fedac2af`) is 1.5.1 without the window: approvals
disabled and the four grants removed. Except for the texts, it equals 1.5.0; a test checks it.

**Anchor sequence 8** (version 1.7.0) pins 1.5.2 and lists 1.5.1 as superseded. Verifier 1.10.0, gates, workflows, recipe, triage,
records and database locator are unchanged.

| When | State |
|---|---|
| Before the merge | the window is still open, until 2026-12-24T06:20:00Z. No run is active, and none starts without a dispatch and an approval by the owner |
| After the merge | any run is refused before a pull or a build |

Going back to 1.5.1 or to sequence 7 is refused. A new window needs a new policy and anchor sequence 9 or later.

## 3. Records and validity

- PR #56 merged as `049391a`; tree equal to the reviewed head; `main` CI 51357983294 green.
- The official vulnerability records still expire on 2026-12-30T14:16:37Z (doc 73).
- The cryptographic tests are still skipped in CI (doc 74 §6).
- **R1 stays blocked.**

## 4. Tests

New `tests/test_policy_1_5_2.py` (5): inert state; equal to 1.5.0 except the texts; every scanner action refused; a run refused
before any pull or build; a record approved in an open window no longer executable. The 1.5.1 tests run on 1.5.1 rebuilt from the
committed file. 12 deliberate defects in the policy and the anchor: all caught [M].

## 5. Next, after the owner's merge

A separate draft PR about the device files: document the behaviour of apko in the pinned version, decide whether the files can be
removed or must be accepted, and review the other gates against the format of the Chainguard images. A new window and a new
dispatch need their own authorizations.
