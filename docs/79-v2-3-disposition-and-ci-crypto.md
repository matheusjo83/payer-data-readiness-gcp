# 79. V2.3 disposition, criterion V2.5, and CI-CRYPTO

Status: **draft PR; it takes effect only with the owner's merge**. Authorized by the owner on 2026-12-23 (doc 05, "V2.3 disposition and
CI-CRYPTO"), from `main` `aa28cfa`. Policy 1.5.4, anchor sequence 10 and the absence of grants are unchanged. No dispatch, no GCP
operation. **R1 stays blocked.**

## 1. V2.3: not passed, residual risk accepted

**V2.3 stays not passed.** Its text in doc 57 §4 and its result in doc 78 are not changed. The owner accepted the residual risk **only
within the experimental security model of ADR 0019** (synthetic data, no cloud credentials, no secrets). Any change of that scenario
ends the acceptance.

The purpose of the criterion, in ADR 0019, is that an earlier approval cannot be reused in another attempt or run:

| Situation | Outcome | Evidence |
|---|---|---|
| The API omits earlier approvals | nothing to reuse | **operational**: three re-runs (doc 78 §3) |
| An earlier comment is typed again | refused | **operational**: V2.2 and V2.4 |
| The API lists earlier and current approvals together | only the current attempt's counts | **offline only**: the gate's check on simulated listings |

**Residual risk accepted:** the third situation was never seen on GitHub, and we found no documentation of what the API does. If the API
starts listing earlier approvals, the protection is the binding by comment, shown offline.

Two consequences, for whoever runs the next campaign:

- An earlier **rejection**, if listed, is not ignored: it refuses a later correct approval. That fails on the safe side.
- The API stops showing earlier approvals, so the listing must be saved before each re-run.

## 2. V2.5: new criterion, for the future only

| # | Check | Pass only if |
|---|---|---|
| V2.5 | Earlier approvals, listed or omitted by the API | In an authorized run with a re-run: (a) the raw listing is saved before the re-run, before the new approval and after it; (b) an earlier comment typed again is refused; (c) execution is released only by an entry naming the current image, run and attempt |

- **Status: pending.** It does not replace V2.3 and is not applied to past runs.
- No dedicated dispatch. It is assessed in the next run that has a re-run authorized for another reason.
- The result must say which case was seen, *listed* or *omitted*. The other stays offline evidence. Offline tests never make V2.5 pass.

## 3. CI-CRYPTO

**Problem:** CI did not install `cryptography`, so the four tests that verify the signature of the probe base were skipped, and CI was
green anyway (doc 74 §6).

**Change**, in the job `python`, already a required check of `main`:

1. Install the packages below from `tools/requirements/crypto.txt`, with hashes, wheels only and no dependency resolution; then `pip check`.
2. Run `tools/checks/check_crypto_tests.py`. It runs the four tests by name and fails unless every one passes. A missing package, a skip
   for any reason, an expected failure or a removed test is a failure.

| Package | Version | Licence | Why |
|---|---|---|---|
| `cryptography` | 51.0.1 | Apache-2.0 OR BSD-3-Clause | the tests |
| `cffi` | 2.1.1 | MIT-0 | needed by `cryptography` |
| `pycparser` | 3.12 | BSD-3-Clause | needed by `cffi` |

The set is complete for CPython 3.13 and 3.14 on Linux x86_64. The other two declared dependencies do not apply: one is for Python
before 3.11, the other for an optional feature.

**How the lock was made.** `lock.sh` starts a container and stays blocked by the preventive gate; it was not used or changed. The new
`lock_crypto.py` reads only PyPI and installs, imports and runs nothing. It compares the size and SHA-256 of each wheel with PyPI's
metadata, and refuses if the dependencies declared inside the wheel are not the reviewed ones. Without options, it checks the
committed lock against PyPI.

**Vulnerabilities.** On 2026-12-23 PyPI listed none for the three versions [M]. As a control, `cryptography` 41.0.0 must return known ones,
and it did. This is one source, on one date; the check runs with the generator, not in CI.

## 4. Verification

| Check | Result |
|---|---|
| The locked wheels in a disposable environment without network, Python 3.14 | 4 of 4 tests pass with 51.0.1; `pip check` clean [M] |
| The same without the package | 0 of 4; the check exits 1 [M] |
| A wrong hash in the lock | pip refuses to install [M] |
| Negative tests in `tests/test_ci_crypto.py`: package absent, class skipped, one test skipped, one removed, expected failure, subtest skipped | the check fails in each [M] |
| 23 deliberate defects in the workflow, the check, the lock and its generator | all caught [M] |

The negative tests also run in CI, on Python 3.13. No failing commit was pushed to show a red CI.

**Limits**
- The check shows that the tests ran, not that they are sufficient. `verify_image_signature.py` is still not part of the gates.
- Who can change the workflow, the check and its tests in one merged pull request can remove the control. The review is what prevents it.

## 5. Next

Owner's merge. Then GATE-PIN, in its own pull request and with its own authorization. R1 stays blocked until then and needs its own
operational authorization.
