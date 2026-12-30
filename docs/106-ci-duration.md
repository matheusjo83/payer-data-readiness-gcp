# 106. CI: where the time goes, and the same tests in less time

Status: **draft PR** (CI-PAR), authorized by the owner on 2026-12-30 (doc 05). Every test and every required check is kept. **One line of `ci.yml` waits for the owner** (§3).
The gate, its policy, anchor, verifier, recipes and grants (none) do not change. R1 stays blocked.

Labels: [M] measured or read; [E] estimate; [P] pending.

## 1. Before

The 21 successful `ci` runs since 23 December, 22:00Z, the two of PR #84 included ([before.csv](evidence/ci-par/before.csv)) [M]:

| | Minimum | Median | Maximum |
|---|---:|---:|---:|
| Queue, slowest job of each run | 2 s | 3 s | 4 s |
| `python` job | 110 s | 184 s | 225 s |
| of which unit tests, one after the other | 88 s | 171 s | 208 s |
| `terraform` job | 62 s | 71 s | 87 s |
| `checkov` job | 25 s | 32 s | 40 s |

- **Critical path:** the unit tests of `python`, in all 21 runs. Queue does not matter.
- **Runners vary a lot.** PR #84 took 225 s and then 153 s, with only documents changed between them. In ten pairs of runs with the same files, the unit tests differed by 3 to 48 s. So one run proves nothing below about 50 s, and the +23 s of doc 105 §6 was not shown to come from that change.

## 2. What changes

**Unit tests** (`tools/ci/run_tests.py`). The same discovery as today, once; then the test classes are shared among one process per processor of the same machine.

- Nothing is selected, whatever files changed. No option or variable leaves a test out.
- **It fails unless every discovered test was reported exactly once.** A process that dies, even with exit code zero, is a failure and never a smaller suite.
- The names of the required checks, the permissions and the dependencies stay the same.

**Terraform** (`tools/terraform/check.sh`). Modules and mutations run in parallel, with the providers already checked against the locks instead of downloading them again.
**This also closes a gap:** a mutation used to count as detected if the copy failed for any reason. Now an unchanged copy must pass first, and only a test that ran and failed counts. The baseline passes and all 8 mutations are detected, so the earlier detections were real [M].

The baseline and the parallel runs follow what the AWS project validated (`iam_mutations.py` at `8d51047`, read only).

## 3. The line for the owner

The bot cannot change workflows. In `.github/workflows/ci.yml`, on this branch, in the browser:

```diff
       - name: Unit tests (lease, cleanup, watchdog, IAM, WIF, cost, checks)
-        run: python -m unittest discover -s tests -v
+        run: python tools/ci/run_tests.py
```

No permission, trigger, action or job changes. SHA-256 of the file before: `807be16e1cf0547c074147e194b8ae62a4cf67638f1ff5725523aad3b3400dc4`; after: `17d49be6a8e26bde45929f2fe603d0642e46e6a52743594701ad0517cef9f665`.
The full suite and the repository checks pass with either line, tried on a clone [M]. Until it is applied, `python` runs as before.

## 4. Results

Local, four processors for each run, three runs of each at the same time [M]:

| | One after the other | Parallel |
|---|---|---|
| Unit tests | 143.8, 143.8, 143.5 s (2,102 tests) | 54.3, 54.1, 54.4 s (2,117 tests) |

Same number of skipped tests (8) and expected failures (1) in both.

On GitHub:

| | Before (21 runs) | After |
|---|---|---|
| Checks of `terraform` | median 62 s, 53 to 78 s | median 53 s, 44 to 56 s: 5 runs of the same commit ([after-terraform.csv](evidence/ci-par/after-terraform.csv)) [M] |
| Unit tests | median 171 s, 88 to 208 s | not measured: the line of §3 is not applied [P]. The first run here, still one after the other, took 151 s [M] |

- **Terraform: a small gain, about 9 s.** The ranges overlap, but chance alone rarely gives such a difference (permutation test, p below 0.001). The 5 runs are from the same ten minutes, so they do not show the variation between days.
- **The whole CI is not faster yet**, because the unit tests are the critical path.
- **Expected after the line** [E]: if GitHub has four processors and gains as much as the local runs, about 65 s for the unit tests, close to `terraform`. At least five runs are needed before calling it a result.

## 5. Considered and not done

| Idea | Why not |
|---|---|
| Choose tests by what changed | 7 of the last 60 merges touched only Markdown in `docs/`, and 37 test files read `docs/`. The gain is small and a wrong choice hides a failure. **The full suite always runs**, also for the protected files of the gate and for unknown impact |
| Split the tests into several jobs | needs new required checks and a job that joins them, which is one more place to fail open. One machine is enough |
| Cache | installing takes about 5 s in `python` and 2 s in `terraform` [M]; a cache is a surface for tampering |
| Skip `main` when the pull request had the same files | `main` does not delay a merge, and is the independent confirmation used at each integration |
| Skip `terraform` when `infra/` did not change | it is not the critical path |

## 6. Verification and limits

- 15 new tests, 2,117 in all. Of 22 deliberate defects, 19 were caught; the other 3 change nothing, because a second barrier refuses the same case. Two harmless changes, as controls, passed.
- A test with a time limit could fail on an overloaded machine. None did in the runs above.
- Tests that share a file outside their own temporary folder would collide. None was seen; a new one must not.
- A longer class than all others sets the minimum: today about 18 s locally.
