# 106. CI: where the time goes, and the same tests in less time

Status: **done**, PR #85 merged as `1b23f71` (CI-PAR), authorized by the owner on 2026-12-30 (doc 05). Every test and every required check is kept. The owner applied the one line of `ci.yml` (§3), and the result is measured (§4).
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

## 3. The line applied by the owner

The bot cannot change workflows. The owner changed `.github/workflows/ci.yml` in the browser (`0610e3b`). The whole difference from `main` in `.github/` is [M]:

```diff
       - name: Unit tests (lease, cleanup, watchdog, IAM, WIF, cost, checks)
-        run: python -m unittest discover -s tests -v
+        run: python tools/ci/run_tests.py
```

No permission, trigger, action or job changes. SHA-256 of the file before: `807be16e1cf0547c074147e194b8ae62a4cf67638f1ff5725523aad3b3400dc4`; after: `17d49be6a8e26bde45929f2fe603d0642e46e6a52743594701ad0517cef9f665`.
The full suite and the repository checks pass with either line, tried on a clone before it was applied [M]. The file in the branch has the second hash.

## 4. Results

Local, four processors for each run, three runs of each at the same time [M]:

| | One after the other | Parallel |
|---|---|---|
| Unit tests | 143.8, 143.8, 143.5 s (2,102 tests) | 54.3, 54.1, 54.4 s (2,117 tests) |

Same number of skipped tests (8) and expected failures (1) in both.

On GitHub [M]. Before: the 21 runs of §1. After: 5 complete runs of `ci` on the same commit, one after the other, all green ([after.csv](evidence/ci-par/after.csv)):

| | Before: median (min to max) | After: median (min to max) | Change of the median |
|---|---:|---:|---:|
| **Critical path** (slowest job) | 184 s (110 to 225) | **68 s (63 to 97)** | **-63%** |
| Unit tests | 171 s (88 to 208) | 53 s (49 to 80) | -69% |
| `python` job | 184 s (110 to 225) | 68 s (63 to 97) | -63% |
| `terraform` job | 71 s (62 to 87) | 51 s (47 to 60) | -28% |
| `checkov` job, not changed | 32 s (25 to 40) | 34 s (31 to 37) | +6% |
| Queue | 3 s (2 to 4) | 3 s (3 to 3) | 0% |

- **The gain is larger than the variation of the runners:** the slowest run after (97 s) is faster than the fastest run before (110 s), although the suite has more tests now.
- **Critical path:** still `python`, in the 5 runs, 12 to 47 s ahead of `terraform`.
- **Variation remains:** two of the five runs took 80 s in the unit tests, the others 49 to 53 s. The same classes took about twice as long in those two, which points to a slower machine [E].
- **Limit:** the 5 runs are from the same ten minutes; the 21 are from several days. Other days can give other values.
- Before the line, five more runs of `terraform` alone gave 44 to 56 s in its checks, against 53 to 78 s ([after-terraform.csv](evidence/ci-par/after-terraform.csv)).

**Coverage** [M]. Each of the 5 runs reported 2,117 of 2,117 discovered tests: 2,100 passed, 16 skipped, 1 expected failure, with the same names and results. Compared by name with the last run of the old command (52859523624), no test is missing and none is newly skipped.
The old command printed 2,114 tests and 14 skipped for the same suite, because it counts a class skipped as a whole (`RealKernel`, 3 tests) as one skip and no test. The reasons to skip are the known ones: shallow checkout, no user namespaces, DuckDB not installed and opt-in local runs.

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
- A longer class than all others sets the minimum: `NothingFreedByACut`, about 18 s locally and 25 to 57 s on GitHub.

## 7. A failure without a known cause (2026-12-31)

In the CI run 52867635158 (PR #89, which changes no Terraform) one mutation, "job egress to all traffic", ended with *the test did not run*, and the check failed, as designed. The script threw away the log that would say why.
The same mutation was repeated 72 times on the workstation, some with two processors for eight copies: it always ran. **The cause is not known** [P]. The script now shows the exit code and the end of the log. It does not try again by itself: that would hide the failure.

## 8. Every required Terraform test is accounted for (2026-12-31)

Status of this section: **done**, PR #90 merged as `789dbdc` (TF-ACCOUNTED). Showing the log was not enough: the owner asked for proof that a missing test fails the CI.

**The hole** [M], with the real Terraform 1.17.3: without its test file, `terraform test` answers `Success! 0 passed, 0 failed.` and exits 0. With one test block less, it is also a success. The case of §7, an execution that does not finish, did fail the check. These two did not.

| Now | How |
|---|---|
| The list of what must run | `tools/terraform/required_tests.json`, written by hand: 27 tests, 15 executions, 143 results. Made from the test files, it would shrink with them |
| Each execution | leaves its results; `accounted.py` compares test by test: absent, skipped, in error, cut in the middle or without a summary are all refused |
| Each mutation | **every** test runs and **only the expected one** fails. Before, any failure counted as a detection |
| The whole | at the end, no execution, profile or mutation is missing or extra. Only then does the script say OK |
| The job | a test refuses `if:`, `needs:` or `continue-on-error`, because GitHub counts a skipped job as a success |

Tests: each of the 143 results is taken away and put in four wrong states, and each case is refused; the output is cut at every line; the case of §7 is repeated through the whole script with a stand-in for Terraform. 12 of 14 deliberate defects are caught; the other two are covered by a second barrier.
A reviewed change can still take a test out of the list and the files together: the list makes it visible, it does not forbid it. The cause of §7 is still not known [P].
