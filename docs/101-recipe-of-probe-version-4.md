# 101. The recipe of probe version 4, in its place

Status: **merged in PR #80 as `f5a6142`**; kept as written. The window is prepared in [doc 102](102-policy-1-5-10-run-window-e.md). Authorized by the owner on 2026-12-24 (doc 05, "Policy 1.5.9 and recipe of version 4", second part), from `main` `eb3c6e1`. Offline: nothing was pulled, built, scanned or run. **R1 stays blocked.**

Labels: [M] measured; [H] hypothesis.

## 1. Contents

One file changes outside tests and documents: `candidates/probe-b2/Dockerfile` becomes the recipe reviewed in doc 99 §3 and authorized by policy 1.5.9.

| Check | Value [M] |
|---|---|
| SHA-256 of the file | `e5ad103f18a95d29eadf2a07730007315ce16f4e9b910e9b2b0561c4fb812ff7` |
| Authorized by policy 1.5.9 on `main` | the same |
| Quoted in doc 99 §3 | the same, byte for byte |
| Size, Git mode and blob | 391 bytes, `100644`, `9dd06717d29846f0a438c8d46d798592d4b3c1b4` |

Compared with the recipe of versions 1 to 3, `6af6e1df…`, there are two lines more, `ENV` and `HEALTHCHECK`, and no other difference.

Unchanged: policy 1.5.9, anchor sequence 21, verifier 1.16.0, probe, inventory, checker, triage, database locator, workflows, and the criteria of doc 99.

## 2. Effect

- The recipes on `main` and the authorized ones are again the same.
- **Still nothing can run.** Approvals are disabled and there is no grant: with this recipe, the pipeline refuses before any pull or build [M].
- The `images` check in CI judges this file by the policy on `main`. It builds nothing.

The tests of policies up to 1.5.8 read the recipe from `candidates/`. They now use the recipe of their time, fixed by its hash; what they require did not change.

## 3. Limit of the evidence on the health check

As in doc 100 §4: the run will show that the check is declared, works, was disabled by the option and was not seen running. It does not show that Docker would have run the check without the option [H].

## 4. Tests

Full suite: **2,035 tests**, no failure, 8 skipped, 1 expected failure [M]. Nine altered recipes (a byte more, line endings, interval, value, user, base, missing lines, the old one, an executable file): **9 of 9 refused** by the tests, with a passing control [M].

## 5. Next, not authorized

The window (anchor 22) with a new database, triage of any new advisory and four grants of at most 24 h; one run with two approvals and no re-run; the closing (anchor 23): doc 99 §5. The official records expire on 2026-12-30 14:16Z.

Global progress: about 45% (44.8), unchanged.
