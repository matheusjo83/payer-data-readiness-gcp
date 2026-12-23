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

- **Status: passed on 2026-12-23, case *omitted*** ([doc 96](96-policy-1-5-8-window-d-closed.md) §3). The campaign of doc 93 had stopped before the re-runs. It does not replace V2.3 and is not applied to past runs.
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
and it did. Repeated the same day after the workflow change, with the same result [M].

**Limits of the lock**
- It covers CI (`ubuntu-24.04`, x86_64, Python 3.13; 3.13.18 in the runs below) and developers on 3.14. Any other Python version,
  architecture or system finds no `cffi` wheel with a listed hash, and pip refuses. A new Python version in CI needs a new lock.
- `candidate.yml` runs the system Python of the runner, outside this lock. No gate module imports `cryptography`.
- The hashes show that the files are the ones PyPI publishes, not that their content is safe.

**Limits of the vulnerability query**
- PyPI's answer comes from the OSV database: one source, on one date. An empty list means "none known and published there", not "none".
- The wheel of `cryptography` carries its own OpenSSL (4.1.1). An OpenSSL flaw shows up only if an advisory is published for the Python
  package too.
- The query runs with the generator, not in CI. A flaw published later does not turn CI red.

## 4. Verification

| Check | Result |
|---|---|
| The locked wheels in a disposable environment without network, Python 3.14 | 4 of 4 tests pass with 51.0.1; `pip check` clean [M] |
| The same without the package | 0 of 4; the check exits 1 [M] |
| A wrong hash in the lock | pip refuses to install [M] |
| Negative tests in `tests/test_ci_crypto.py`: package absent, class skipped, one test skipped, one removed, expected failure, subtest skipped | the check fails in each [M] |
| 23 deliberate defects in the workflow, the check, the lock and its generator | all caught [M] |

The negative tests also run in CI, on Python 3.13. No failing commit was pushed on purpose to show a red CI.

**The workflow change was made by the owner**, in the browser, because the bot's token cannot change workflows. It took three commits, all
with a verified signature and touching only `ci.yml`:

| Head | `ci.yml` SHA-256 | CI run | Result [M] |
|---|---|---|---|
| `518b3d1` (bot) | without the new steps | 51376188003 | `python` red: 2 tests require the steps |
| `4600fcb` (owner) | `be0f849d…` | 51393125029 | the 4 tests pass; `python` red: 8 trailing spaces in line 35 |
| `b39eef9` (owner) | `8ce82116…` | 51394386704 | the 4 tests pass; `python` red: 3 trailing spaces left |
| `3ac4a68` (owner) | `807be16e1cf0547c074147e194b8ae62a4cf67638f1ff5725523aad3b3400dc4`, as prepared | 51395381959 | all green: "4 of 4 passed; cryptography 51.0.1" |

The trailing spaces did not change what the workflow does. The tests that require the exact line were kept as they were. In CI, 10 tests
are still skipped, before 14; none of them is cryptographic.

**Limits**
- The check shows that the tests ran, not that they are sufficient. `verify_image_signature.py` is still not part of the gates.
- Who can change the workflow, the check and its tests in one merged pull request can remove the control. The review is what prevents it.

## 5. The owner's gh login on the workstation

Doc 54 (T5) records that the owner's `gh` login was removed. On 2026-12-23 it was there again, inactive, with the `workflow` scope. It was
noticed when a push by the bot was refused for lack of that scope. **It was not used by the automation in this work.** The owner removed it
the same day; only the bot is left, with `gist`, `read:org` and `repo` [M].

- **Probable origin [H]:** an interactive `gh auth login` in the browser, asking for `workflow`, followed by a push of a branch in the AWS
  repository. The shell history has the commands but no dates. The Git configuration file, which the next command writes, dates from
  2026-12-21, about 20:46Z.
- **Why it matters:** while it was there, a program running under this user could have changed workflows with the owner's identity.
- **Limit:** `gh auth logout` does not revoke the token at GitHub. Only the owner can revoke it, in the account settings.
- Workflow changes in both repositories should be made in the browser.

## 6. Next

Owner's merge. Then GATE-PIN, in its own pull request and with its own authorization. R1 stays blocked until then and needs its own
operational authorization.
