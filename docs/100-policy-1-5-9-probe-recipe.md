# 100. Policy 1.5.9 and anchor sequence 21: the recipe of probe version 4 is authorized, and nothing can run

Status: **merged in PR #79 as `eb3c6e1`**; kept as written. The recipe follows in [doc 101](101-recipe-of-probe-version-4.md). Authorized by the owner on 2026-12-24 (doc 05, "Policy 1.5.9 and recipe of version 4"), from `main` `cf10720`. Offline: nothing was pulled, built, scanned or run. **R1 stays blocked.**

Labels: [M] measured or read; [H] hypothesis.

## 1. Contents

**Policy 1.5.9**, `6ff8007cb59f4e456650661fe785069f0538f4c1053a68c7711a31b20d800af2`, differs from 1.5.8 in one authorization, besides the version and the description (tested field by field):

| Entry | 1.5.8 | 1.5.9 |
|---|---|---|
| Build of `pdr-candidate/probe-b2:1` | recipe `6af6e1df7c01078850e34a8e02b76dadda6e6f571d029897ac226b4dc52c7506`, versions 1 to 3 | recipe `e5ad103f18a95d29eadf2a07730007315ce16f4e9b910e9b2b0561c4fb812ff7`, version 4 (doc 99 §3) |

**Anchor sequence 21**, version 1.20.0, pins this policy and lists 1.5.8, `c83a10ba…`, as superseded. A return to an earlier sequence is refused.

Unchanged: approvals (disabled), grants (none), the pull authorizations, R1's entries, verifier 1.16.0, gates, workflows, triage, database locator, probe, checker, and every criterion of doc 99.

## 2. What it allows

- **No run.** With either recipe, the pipeline refuses before any pull or build, today and 30 days later [M]. A run also needs a window: approvals, four grants and a new database.
- The `images` check will accept the new recipe, and only it. One byte more, another line ending, user, interval or image name is refused [M].
- **Between this merge and the next change**, the recipe on `main` is the old one, no longer authorized. This is intended, as in doc 72 §3: it cannot be built, not even in a window.

## 3. The next change

After the owner's review and merge, and a green CI on `main`, a separate pull request puts the recipe in `candidates/probe-b2/Dockerfile`. Its bytes must give exactly the hash above. The two pull requests are never open together.

## 4. Limit of the evidence on the health check

What the run can show: the image declares the check; its command works, because the probe starts it by hand; the container was started with `--no-healthcheck`; and in 10 s neither the check's mark nor another process appeared, with a check due once a second.

**It does not show that Docker would have run the check without the option.** That is Docker's documented behaviour [H]. Showing it would need a second container, started with another command, and the gate refuses any other command by design.

So the results of HC.1 and HC.2 must be reported as "**declared, kept in the evidence, disabled by the option, and not seen running**". They must not be reported as proof that the option alone prevented it. The report of the campaign must repeat this limit.

## 5. Tests

New `tests/test_policy_1_5_9.py`, 8 tests: the exact difference from 1.5.8, which is rebuilt and compared by digest; the new recipe accepted and altered ones refused; no run without a window; and, in a synthetic window, only the new recipe builds.
Full suite: **2,034 tests**, no failure, 8 skipped, 1 expected failure [M]. Deliberate defects in the policy and the anchor: **11 of 11 caught**, with a passing control [M].

## 6. Next, each with its own authorization

1. Review and merge of this pull request, and `main` CI green.
2. The recipe's pull request, already authorized for after step 1.
3. The window (anchor 22), one run with two approvals and no re-run, and the closing (anchor 23): doc 99 §5. **Not authorized.**

Global progress: about 45% (44.8), unchanged.
