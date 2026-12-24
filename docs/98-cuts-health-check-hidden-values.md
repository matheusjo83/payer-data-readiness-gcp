# 98. Cuts that free no secret, health check disabled, hidden variable values: verifier 1.16.0, anchor sequence 20

Status: **merged in PR #77 as `d21476f`, implemented offline**; kept as written. The decision of §6 was option A, and [doc 99](99-probe-version-4.md) §5 replaces the plan. Authorized by the owner on 2026-12-23 (doc 05, "N12, health check and variable values"), from `main` `33b8dbc`. Closes N12 of [doc 88](88-image-and-isolation-review.md) offline, and adds two controls to [doc 97](97-what-the-approver-sees.md).
Policy 1.5.8, the workflows, the recipes, the probe, the shared sanitizer, approvals (disabled) and grants (none) are unchanged. **Rule A stays in force. No window is authorized. R1 stays blocked.**

Labels: [M] measured or read in code; [E] estimate; [H] hypothesis.

## 1. N12: sanitize before cutting

The sanitizer recognizes some secrets by what is around them. If a cut removes the first line of a private key, or the label `password:`, what is left looks harmless. The new module `text_guard.py` serves both the container's output and the errors of the gate's tools.

| Cut | What happens now |
|---|---|
| A line over 1,000 characters is removed | keys, and values on the line after their label, are replaced **before** the line goes |
| The middle of a long stream is dropped (only 64 KB are kept from each end) | the gate remembers, at the cut, whether a key was open and the last 256 bytes. The rest of the key, or the value of a lost label, is not shown |
| A JSON text over several lines loses a part | withheld whole, because its fields can no longer be judged by their names. Lines that are each a complete JSON text are not affected |
| A known secret of many lines | each line is looked for too |
| Cleaning takes more than 30 s for one stream of the container (20 s for a tool's error) | that text is withheld; the exit code does not change |

Before, the key of doc 97 §3 was printed; now it is not [M]. Output without a cut and without a long line is as before: 800 random texts compared [M].

**A fault found in the final review and corrected:** in the errors of the tools, colour codes were removed from the text shown, but not from what came before the cut. A coloured `password:` just before the cut let the value after it appear [M]. It has a test.

| Cost | 1.15.0 [M] | 1.16.0 [M] |
|---|---|---|
| Container output, worst hostile text tried | 4.4 s | 4.4 s |
| Passing 300 MB through the container's reader | 0.01 s | 0.7 s |
| Tool errors, worst of 165 hostile texts | 2.3 s | 2.2 s; 3.3 s with other tests running |
| Extra memory with 300 MB of tool errors | 1 MB | 2 MB |

One measurement each, on the owner's machine.

## 2. The image's health check does not run

- `--no-healthcheck` is now one of the container's fixed options. A health check would be a second command, running during the execution.
- **The image's own configuration is kept.** SG3 records it exactly, and the approver reads: `Health check: DISABLED by the gate (--no-healthcheck). The image declares: [...]`.
- The `build` job shows this text in `summary.txt`, as before. The `execute` job now also writes it, from its own rebuilt image, to `what-runs.txt`.

## 3. Variable values are hidden unless classified as safe

The approver sees every variable's **name**. The **value** is shown, and kept in the evidence, only if the name and the whole value match the list `SAFE_VALUES`:

| Variables | Values accepted |
|---|---|
| `PATH` | absolute folders in lower case |
| `LANG`, `LC_ALL`, `TZ` | common locales; UTC |
| `SSL_CERT_FILE`, `SSL_CERT_DIR` | the standard system places |
| `PYTHON_VERSION` | a version 3 number |
| `PYTHONUNBUFFERED`, `PYTHONDONTWRITEBYTECODE` | `1` |
| `container`, `SOURCE_DATE_EPOCH` | `oci`; a number |

- Any other value: `hidden: not classified as safe to show`.
- **A hidden value that can change which code runs is refused**, as `config_not_showable`: `LD_PRELOAD`, `PYTHONPATH`, `BASH_ENV` or an unusual `PATH`, for example. Nobody could judge it.
- What looks like a secret is still refused, and a secret of the job is looked for by value in the whole configuration, hidden values included. The refusal gives only the position.
- The list is code, pinned by the anchor, not policy. Changing it is a reviewed change of the gate.

With the variables usual in the official Python images, which R1's recipe uses, the configuration passes and two are hidden: `GPG_KEY` and `PYTHON_SHA256` [M, typed by hand, not read from the image].

**Limit.** The approver learns that a hidden value exists, not what it is. To see one, its form must be added to the list.

## 4. Tests

- Full suite: **1,996 tests**, no failure, 8 skipped, 1 expected failure [M]. New: 13 for the container's output, 5 for what the approver sees, 2 for the tools' errors.
- Deliberate defects, with the hashes recomputed: **53 of 53 detected**, with a passing control [M]. Two of them remove the time limit itself, and are detected because the test never ends.
- Earlier rounds left three gaps in all. They are closed, and one was a real fault. The fault of §1 was found while closing the last.
- **Not shown:** the behaviour with real Docker, a real image or GitHub.

## 5. Which evidence still applies

The rule of doc 97 §5 holds: nothing made with 1.14.0 is operational evidence of 1.16.0. What changes:

| Evidence | Doc 97 | Now |
|---|---|---|
| **IS.1 to IS.11** | fact about the same command | **new evidence needed**: the container's command has one more option, and the code that shows the output changed |
| GP.1 to GP.3, build, scans, SG3 on a real image, text for the approver | new validation | the same |
| GP.4, cleanup | still applicable | the same; seen again in the run |
| V2.5 | still applicable | the same; no repetition proposed |

## 6. Plan of one consolidated revalidation, not authorized

One campaign for 1.15.0 and 1.16.0 together. Version 1.15.0 never ran and needs no campaign of its own.

| Step | Content | Who |
|---|---|---|
| 1 | Merge of this pull request | owner |
| 2 | Probe version 4, offline (decision below) | agent; owner merges |
| 3 | Window PR: new database less than 24 h old, triage of new advisories, approvals enabled, four scanner grants of at most 24 h, **anchor 21** | agent; owner merges |
| 4 | One dispatch of `probe-b2` | bot, when authorized |
| 5 | **Approval 1**, `build`. Before approval 2, `summary.txt` is compared with the recipe | owner |
| 6 | **Approval 2**, `execute`, attempt 1. Then `probe_check.py` on the published files | owner |
| 7 | Closing PR, whatever the result: approvals disabled, no grant, R1's entries back, **anchor 22** | agent; owner merges |

**Judged:** GP.1 to GP.4; IS.1 to IS.11, unchanged; the text for the approver equal to the recipe, in `summary.txt` (`build`) and in `what-runs.txt` (`execute`); `--no-healthcheck` in the recorded command. **Two approvals, no re-run, no deletion.** With a single execution, the name of the evidence file does not conflict.

**Stops at once, without a retry,** in the cases of doc 89 §5, or if the text shown differs from the recipe.

### Decision: probe version 4?

Today the probe declares no health check, and both its variables are classified as safe. A run would show that the option was given, but not that a declared check stays off, nor that a value is hidden.

| Option | For | Against |
|---|---|---|
| **A. Version 4**, declaring a health check that would leave a mark in `/tmp`, and one harmless unclassified variable (**recommended**) | both controls are seen in a small run, before R1 | one more offline PR. The recipe changes, so its authorization in the policy does too; IS.11 expects one more name |
| B. Version 3 as it is | faster | these two controls stay as offline evidence until R1, whose image has hidden variables [E] |

The absence of the mark counts only with the check present in the image's record and enough time for it to have run.

**The vulnerability database is a risk to the schedule.** The window needs a new snapshot. Doc 92 §7 expected one with more advisories, and SG1 refuses the probe until each has its own triage entry. The official records in use expire on 2026-12-30 14:16Z. The snapshot was not looked at here.

## 7. Effect on the chain of trust

| Item | Before | Now |
|---|---|---|
| Anchor `security/trust/gcp.json` | sequence 19, version 1.18.0 | **sequence 20, version 1.19.0** |
| Verifier | 1.15.0, `8089739d…` | **1.16.0**, `081fc9f5b11bf95a48955ecb92438b7acaeeeea9869f67e61fd7b473950503a8` |
| `text_guard.py` | — | `de793597ca5a21ff0e5edc49845d02640c95343adfc0291ca274e123fdc6b27e` |
| `container_run.py` | `42538e58…` | `129f17a1030c6edb8fa1bcff16f15aba57d2ffdd33d4e623103a080778e4f4a2` |
| `build_pipeline.py` | `381aa68d…` | `ca9b46490d46719f343239bca99f9a9db6553e4216ff24d23c9fe9e5e31eb555` |
| `candidate_run.py` | `e1eb5800…` | `10fb69bf9d07dc627c24b9b15396411da8c7e43b477247e97e66c718b054c551` |
| `sg3_image.py` | `82fd9324…` | `ec47ed201c3de53917903a82074d83849fa3ece936706154660966f11e15cb51` |
| Pinned files | 15 | **16**, with `text_guard.py` |
| Policy | 1.5.8, `c83a10ba…` | the same, inert |

- Verifier 1.15.0 is superseded; going back to an earlier sequence is refused, and tested. No workflow change was needed.
- **For the review:** the five files above, `producers.py`, `gate/__init__.py` (version) and `gcp.json`.

## 8. Global progress

**About 45% (44.8), unchanged**, by the rules of doc 82 §8. As in doc 97 §7, the metric does not show the pending revalidation.

## 9. Next, each with its own authorization

1. Review and merge of this pull request.
2. Decision of §6: probe version 4 or version 3.
3. The window PR, the campaign and the closing.
4. Still open: the attempt number in the name of the evidence file (a workflow change, by the owner), needed only for campaigns with more than one execution.
5. R1 stays blocked: it also waits for the direction of DuckDB (docs 83 and 84) and the build record of ADR 0020. V2.3 stays not passed.
