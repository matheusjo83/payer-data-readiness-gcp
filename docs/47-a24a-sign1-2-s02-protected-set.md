# 47. A24A-SIGN.1.2: S-02 protected-set integrity without git history (B5)

Status: implemented offline on `ci-s02-integrity-offline` (owner brief A24A-SIGN.1.2, 2026-12-15).
B5 is **implemented on the branch**. It closes only after the merge and a green `ci` on `main`.
B1–B4 are not implemented here (SIGN.2).
Approvals stay disabled; the zero-Critical gate is unchanged. No cloud call; cost USD 0.00 [M].

## 1. Original failure

After PR #15 was squash-merged as `00a0fde`, the `python` job of `ci` on `main` failed:

- 1044 tests collected, 1 failure, 9 skips, 1 expected failure (EEF-18) [M].
- The failing test was `test_s02b.Scope.test_s02_original_tooling_and_evidence_unchanged`.
- `terraform` and `checkov` were green.

**Cause**
- A24A-SIGN.1 pinned the diff base of that test to `febfc42`, the last commit before the A-24a-R3 gate.
- CI checks out a single commit (shallow, depth 1), so `febfc42` is absent there.
- `git diff -U0 febfc42` then printed nothing and exited with an error that the test did not check.
- The empty line list was compared with `S02_GATE_DIFF` and the assertion failed.
- On the PR run the test had skipped (no `origin/main` in the merge checkout), so the PR checks did not
  catch it.

The failure was reproduced exactly in a local `--depth 1` clone of `00a0fde`: same totals, `febfc42`
absent (§6, scenario A).

## 2. Two distinct checks

| Check | Needs history | Where it runs | On failure |
|---|---|---|---|
| **Mandatory content check** `test_s02_protected_set_matches_manifest` (`tools/checks/protected_set.verify`) | no: `git ls-files` (index only) and file bytes | every checkout, including CI's shallow one | fails; never a skip |
| **Complementary history check** `test_s02_gate_diff_against_pre_gate_history` (`protected_set.pre_gate_diff`) | `febfc42` | full clones (local) | fails; without `febfc42` it is *not applicable* and is reported as a skip that names the mandatory check |

**What the mandatory check does**
- It lists the tracked files under the scope with `git ls-files -s -z`.
- The set of paths must equal the manifest's set exactly. A protected file that is no longer tracked
  fails (removed). A tracked file under the scope that is not in the manifest fails (added).
- Each file's SHA-256 is computed over its bytes. Files are opened with `O_NOFOLLOW` and must be regular
  files.
- It fails closed on:
  - git modes other than `100644` and `100755` (for example a symlink `120000` or a submodule);
  - a symlink in the checkout, including a symlinked parent directory;
  - a tracked file missing from disk;
  - git being unable to list the index.
- Error messages name the path and 12-character hash prefixes only, never file content.

**Manifest:** `tests/fixtures/s02_protected.sha256` (the `sha256sum` format). It is parsed strictly:
- ASCII only, with LF line endings and a final newline;
- a size limit of 1 MiB;
- each line is `<64 lowercase hex>  <path>`;
- paths are sorted, with no duplicates;
- paths are relative and normalized: no leading `/`, no `.` or `..` segments, no empty segment, no
  backslash, only `[A-Za-z0-9._+@-]` in a segment;
- every path is inside the scope.

The manifest lives under `tests/fixtures/` because the repository ignores `data/` directories.
A first attempt at `tests/data/` was refused by `git add` (rework, §9).

**Never regenerated.** Tests and CI only read the manifest. A static test asserts that the module
contains no write call. The manifest was produced once, by hand, with this command, run at the
repository root:

```
git ls-files -z -- <scope> | LC_ALL=C sort -z | xargs -0 sha256sum
```

**What the complementary check does**, when `febfc42` is in history:
- The changed lines of `tools/s02/cases.py` since `febfc42` must equal `S02_GATE_DIFF` exactly. This is
  the R3 SG5 gate before the S-02 catalog container (doc 45 §7).
- No other path in the scope may have changed since `febfc42`. This preserves the earlier assertion
  that nothing else changed.
- The SHA-256 of the current `cases.py` must equal the manifest entry.

## 3. Scope and authorized origin of the hashes

**Scope**
- `tools/s02`;
- `docs/evidence/v0.3.0`;
- `docs/evidence/v0.4.0`;
- `eef/core`, `eef/contracts`, `eef/templates`, `eef/conformance`;
- `dist/eef`.

**Size:** 150 tracked files, 7 698 771 bytes (about 7.7 MB) [M]. 147 have mode `100644` and 3 have mode
`100755`; there are no symlinks or submodules.

The working tree was **not** assumed correct because it was clean. Every hash was derived from an
earlier authorized state with git plumbing (read-only); 0 problems. The script is kept outside the
repository.

| Origin | Files | Proof |
|---|---|---|
| Kit tag `eef-kit-v1.0.0` (`b232b6d`, owner-released, A-16.1) and `dist/eef/KIT-MANIFEST.json` | 27 | byte-identical to the tag and equal to the KIT-MANIFEST entry |
| Kit tag plus the kit tar hash | 1 (`KIT-MANIFEST.json`) | byte-identical to the tag; tar sha256 `70718580…` |
| Kit tag plus `price-snapshots/SHA256SUMS` | 2 | byte-identical to the tag and equal to the SHA256SUMS entry |
| Kit tag only (v0.3.0/v0.4.0 evidence and S-02 tooling) | 112 | byte-identical to the tag |
| EEF-17 sanitization (A-19, PR #7, `94ffa0b`, accepted A-19.1) | 5 | equal to the `sanitized_sha256` of the `SANITIZATION.json` records; for each, the `original_sha256` equals both the blob at `original_commit` and the kit-tag blob; equal to the blob at `94ffa0b` |
| EEF-17 records (`SANITIZATION.json`) | 2 | equal to the blobs at `94ffa0b` |
| Authorized exception `tools/s02/cases.py` (A-24a-R3, PR #14) | 1 | the `febfc42` version is byte-identical to the kit tag; `git diff febfc42` gives exactly `S02_GATE_DIFF` (6 lines) |

The comparisons with the tags show no other difference:
- `eef-kit-v1.0.0` → `HEAD` changes only the 5 EEF-17 files, the 2 EEF-17 records and `cases.py`;
- `febfc42` → `HEAD` changes only `cases.py`.

No protected file was modified to match the manifest.

## 4. Untracked and ignored files

The check covers what git tracks. CI checks out exactly that set.

Untracked and ignored files under the scope are outside it, for example the local kit tar
`dist/eef/eef-kit-1.0.0.tar` (git-ignored) and `__pycache__`. The kit tar has its own check:
`tools/eef/package.py --check` compares it with the tar sha256 in `KIT-MANIFEST.json`, which is itself
protected.

Only the content is pinned, not the git mode. A mode change alone (for example `100755` → `100644`)
does not fail the check; the adversarial test 2b documents this.

## 5. Limits of the control

- The manifest is **not an independent signature**: it lives in the same repository as the files it
  protects.
- One pull request can change the manifest and the protected files together, and the content check will
  pass. Any change to `tests/fixtures/s02_protected.sha256` needs explicit review. The complementary
  history check still flags such a change on a full clone (test 13b), but it does not run in CI.
- It is not equivalent to IAM, organization protection or an external trust root. The account has no
  GCP organization (Q-03).
- It offers no protection against a compromised host or repository: whoever can write `main` and the
  test can change both.
- Text search and hash comparison detect changes; they prove nothing about the authenticity of the
  original content beyond the origin chain in §3.
- This fix is not extended into another security framework.

## 6. Reproduction (local temporary clones; nothing published)

| Scenario | Checkout | `febfc42` | Result [M] |
|---|---|---|---|
| A. original failure | `--depth 1` clone of `00a0fde` | absent | `test_s02b`: 1 failure (same test). Full suite: 1044 tests, 1 failure, 9 skips, 1 expected failure, identical to CI |
| B. fix, shallow | `--depth 1` clone of the branch | absent (`git cat-file -e` fails) | the mandatory check passes. The complementary check is not applicable (skip with the reason). Full suite: 1066 tests, OK, 10 skips, 1 expected failure |
| C. fix, full history | full clone of the branch | present | both checks pass |
| D. tampering | copy of B with one byte appended to `docs/evidence/v0.4.0/s02/cleanup.log` (copy only) | absent | the mandatory check fails: `content changed (expected sha256 353321b39635…, got 52c8962e807f…)` |

**CI configuration:** not changed (workflows, ruleset, fetch depth). The full clone was not the only
evidence: B and D are shallow.

## 7. Adversarial tests (`tests/test_s02_protected_set.py`)

Each scenario runs on a synthetic local git repository in a temporary directory. A pre-gate commit is
followed by an authorized change; shallow clones are made through `file://`. No real evidence or
protected file is touched.

| # | Scenario | Expected | Observed |
|---|---|---|---|
| 1 | intact content | both checks pass | pass |
| 2 | modified file | `content changed`, no content in the message | as expected |
| 2b | mode change only | passes (only content is pinned; documented) | as expected |
| 3 | removed (`git rm`) | `removed` | as expected |
| 3b | deleted from disk only | `missing from the checkout` | as expected |
| 4 | file added to the index (untracked alone: ignored, documented) | `added` | as expected |
| 5 | manifest missing | `is missing` | as expected |
| 6 | malformed manifest: empty, no final newline, CRLF, one space, uppercase hex, comment, non-ASCII, unsorted, oversize | `invalid` for each | as expected |
| 7 | duplicate entry | `duplicate entry` | as expected |
| 8 | invalid hash (short, non-hex, long); wrong but well-formed hash | `invalid`; `content changed` | as expected |
| 9 | path outside the scope or ambiguous: absolute, `..`, `//`, `./`, backslash, space, prefix collision | `invalid` | as expected |
| 10 | symlink: committed (mode 120000); only in the checkout | `unexpected git file type`; `symbolic link in the checkout` | as expected |
| 10b | symlinked parent directory | fails closed | as expected |
| 10c | not a git checkout | `git ls-files failed` | as expected |
| 11 | shallow clone without the pre-gate commit | history check not applicable; content check runs and still detects tampering | as expected |
| 12 | full clone with the pre-gate commit | both checks pass | as expected |
| 13 | divergence in `cases` | both checks fail | as expected |
| 13b | another file changed **and** the manifest rewritten | content check passes (§5 limit); history check fails | as expected |
| 14 | `S02_GATE_DIFF` divergence (a pinned line missing or extra) | history check fails | as expected |

The test file also checks two properties of the committed manifest: it has 150 entries, and the module
makes no write call.

## 8. CI and governance

**Checks run locally, all passing:**
- `check_repo`;
- provenance;
- IAM policy;
- Terraform policy;
- workflows;
- the `exec_paths` tripwire;
- policy load (gate 1.1.0);
- EEF conformance;
- field dictionary;
- kit `package.py --check` (tar `70718580…`);
- EEF evidence scan (0 findings);
- reproducible cost estimate.

**Images judge:** the base-commit judge copy of `main`, run on a simulated PR merge commit, gives
`static_evaluation_completed` with build=false.
- `tests/test_s02b.py` is classified `security` because it pins container text.
- Nothing is built, scanned or run by any workflow.

**Not changed:** workflows, ruleset, required checks (`python`, `terraform`, `checkov`, `images`), `eef/`,
`dist/`, any protected file.

**Test count:** 1066 collected (+22 from 1044) [M].
- 21 come from the new adversarial file.
- 1 comes from splitting the S-02 test in two.
- Locally: 8 skips. In a shallow checkout: 10 skips; the extra one is the complementary history check.
- EEF-18 stays the only expected failure.

## 9. Effort (agent wall-clock from local timestamps, UTC [M]; intervals not added twice)

| Step | Interval | Content |
|---|---|---|
| Prototype (before the brief) | about 21:48–21:50 | scratch manifest of 150 files, approach proposal |
| Preflight | 21:52:17–21:53 | state, CI log, versions, branch created |
| Origin of the hashes | 21:53–21:55 | read-only provenance script, 0 problems |
| Implementation | 21:55–21:58 | module, manifest, test split, adversarial file |
| Tests and checks | 21:56–21:58 | adversarial file 0.3 s; full suite 37 s; repository checks |
| Rework | about 21:57–21:58 | static write test too broad (`os.open`); manifest moved from the ignored `tests/data/` to `tests/fixtures/` |
| Reproduction and images judge | 21:58–22:00 | scenarios A–D in temporary clones; full suite 36–38 s per clone |
| Records | from 22:00 | this document and the collaboration records |
| Review and CI | recorded in the PR | — |

Owner time: not measured. Cloud cost: USD 0.00.
