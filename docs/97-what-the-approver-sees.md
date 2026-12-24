# 97. What the approver sees of the image, and a bounded error sanitizer: verifier 1.15.0, anchor sequence 19

Status: **merged in PR #76 as `33b8dbc`, implemented offline**; kept as written. [Doc 98](98-cuts-health-check-hidden-values.md) corrects N12, disables the health check, hides unclassified variable values and replaces the plan of §5. Authorized by the owner on 2026-12-23 (doc 05, "N3 and N10"), from `main` `e431cd4`. Implements N3 and N10 of [doc 88](88-image-and-isolation-review.md).
Policy 1.5.8, the workflows, the recipes, the container driver, approvals (disabled) and grants (none) are unchanged. **Rule A stays in force. R1 stays blocked.**

Labels: [M] measured or read in code; [E] estimate; [H] hypothesis.

## 1. N3: what will run is shown before the approval

`summary.txt`, the file reviewed before approving, now has this part. Example with the probe's values, from a synthetic archive:

```
--- What the container will run (from the image's configuration, exact, in JSON text) ---
Image ID: sha256:afc4cadc...  Config: sha256:afc4cadc...  SG3 result: 976fde46...
Entry point: ["/usr/bin/python", "-I", "/opt/probe/probe.py"]
Command: []
Runs: ["/usr/bin/python", "-I", "/opt/probe/probe.py"]  in "/"
User: 10001:10001, fixed by the gate; the image declares "10001"
Health check: none
Shell: default  Stop signal: default  Stop timeout: default
Variables of the image: 2
  "PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
  "SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt"  <- ATTENTION, can change which code or certificates are used
```

| Rule | How |
|---|---|
| **Bound to the image** | the text comes only from the SG3 result whose hash is in the record, and only if its image ID and configuration digest are the record's. Otherwise: `review_incomplete`, with no review file, no job output and no approval text |
| **Exact** | JSON in ASCII: control, invisible and non-Latin characters appear as codes, and the original can be rebuilt. `::`, `##[` and HTML characters are coded too |
| **Whole or refused** | at most 64 variables or arguments, 1,000 characters each, 16,000 in all, and 1 MB of configuration. Over that, `config_not_showable`. Nothing is cut |
| **Ambiguity refused** | a key repeated, in another spelling or **unknown**; a text where a list is expected, which Docker accepts; a repeated variable or one without `=`; an unknown form of health check; a relative folder; an empty program |
| **No command refused** | neither entry point nor command: `command_absent` |
| **Secrets refused, not shown** | by name (`..._TOKEN=`), by form (keys, credentials, links with passwords, encoded data) and by value (the job's own). The refusal gives only the position, such as "variable 2 of 3" |

**A health check is shown with a warning, not refused**, because the authorization asks to present it. The option `--no-healthcheck` of doc 88 **was not added**: it would change the container's command, and with it the evidence of IS.10. It can be decided when an image
has a health check. The probe has none.

**Limits.** A secret of unknown form under an innocent name would be shown. The warning marks a short list of known variables. E-mail addresses, public IP addresses and random identifiers in the configuration are refused too, which can stop a legitimate image.

## 2. N10: the error sanitizer

The cause is confirmed: the time grows with the **square** of the length of a line.

| Text | Before [M] | Now [M] |
|---|---|---|
| `a-a-…`, one line of 8 KB | 2.0 s | 0.001 s |
| the same, 16 KB | 8.1 s | 0.001 s |
| the same, 64 KB, the most that is read | **153.9 s** | **0.004 s** |
| Worst of 165 hostile texts of 64 KB (lines of 1,000) | not run | **2.3 s** |
| Ordinary compiler output, 64 KB | 0.07 s | 0.05 s |
| Extra memory with 300 MB of error text | **603 MB** | **2 MB** |

One measurement each, on the owner's machine.

| Limit | Value |
|---|---|
| Size of a line | 1,000 characters; a longer one is removed whole and its size is stated |
| Text read | the last 64 KB, as before |
| Time | 20 s, enforced by a timer that also interrupts a regular expression; then the text is withheld |
| Memory | only the end of a tool's error text is kept while it runs, whatever its size. Normal output is still kept whole, because the scans need it |

- **The real result does not change.** The exit code and the refusal are decided before and are the tool's own. Without long lines, a cut or a multi-line secret, the text is the same as in 1.14.0: 2,500 random texts compared.
- **Removing a line must not free a secret beside it.** So these go too: a private key that starts in the removed line, or before the part that was read; a value on the line after its label; a JSON text with long lines; each line of a known secret of many lines.
- The shared sanitizer, `evidence_sanitizer.py`, was **not** changed. It stays slow for long lines in the tools that publish evidence outside the gate's run.

## 3. Found on the way

| # | Finding | State |
|---|---|---|
| — | An encoded secret right after `=`, as in `X=...`, was not seen by the shared sanitizer | corrected here for the image's configuration, by examining the value alone |
| **N12** | In the **container's output** (doc 90), a private key whose first line is longer than 1,000 bytes would lose that line, and the rest would be printed [M, offline] | **not corrected, outside this authorization.** Low risk: the container has no network and gets no secret of the job. Proposed with the next change of the driver |

## 4. Tests

New `tests/test_gate_what_runs.py` (27) and `tests/test_gate_error_text.py` (18). The synthetic images now have a command; the anchor and GATE-PIN tests go to sequence 19.

- Deliberate defects, with the hashes recomputed: **64 of 64 caught**, with a passing control. The first round left four: three gaps in the tests, closed, and one redundant condition, removed. Closing them showed the encoded secret of §3.
- Full suite: 1,976 tests, no failure, 8 skipped, 1 expected failure.
- **Not shown:** the behaviour with a real image, a real Docker error, or GitHub.

## 5. Does the evidence of probe version 3 still apply?

It was made with verifier **1.14.0**. **None of it is operational evidence of 1.15.0.** The question is which facts do not depend on what changed.

What changed in the run's code [M]: in `candidate_run.py`, only `build` and `prepare`, which write the review files; in `build_pipeline.py`, the error text and **the function that starts Docker, git and the scanner**; in `sg3_image.py`, the reading and checking of the
configuration. Equal byte for byte: `candidate.yml`, `container_run.py`, SG0, SG1, SG2 and, except for the pins and the version number, the whole verifier, with SG4 and SG5. The container's options did not change.

| Evidence | Class | Why |
|---|---|---|
| **IS.1 to IS.9, IS.11** | **still applicable as a fact about the driver's command**; repeat at the next run | same command, same driver, same probe. But GitHub's machine and Docker change with time |
| **IS.10** | still applicable for the driver; repeat | the code that records the command and the output is equal |
| **V2.5** | **still applicable; no repetition proposed** | it is about GitHub's listing and the comparison of the comment, both unchanged |
| **GP.4**, cleanup | still applicable; seen again in any run | workflow and function equal |
| **GP.1**, order | **new validation** | same workflow, but other pinned files |
| **GP.2**, identity | **new validation** | it is about the identity itself, which is new |
| **GP.3**, SG4 | **new validation** | same decision code, but it receives an SG3 result with new content |
| Build, pulls and scans until the record | **new validation** | every tool is started by new code, never used with the real Docker |
| SG3 on a real image | **new validation** | an unexpected key in a real configuration would now be refused |
| Text for the approver | **never shown in operation** | new |
| N10 | offline evidence only | it needs a tool that fails; provoking a failure is not proposed |

**Recommendation:** before R1, one short run of the probe with 1.15.0: build and one execution, **two approvals**, no re-run and no deletion. It would judge GP.1 to GP.4, IS.1 to IS.11, and the new text against the recipe. It needs a window PR (anchor 20) and a closing PR
(anchor 21), each authorized. The alternative, using R1 itself as the validation, would mix two causes of failure in a much longer build. Historical evidence stays as it is: version 2 **partial**, V2.3 **not passed**.

## 6. Effect on the chain of trust

| Item | Before | Now |
|---|---|---|
| Anchor `security/trust/gcp.json` | sequence 18, version 1.17.0 | **sequence 19, version 1.18.0** |
| Verifier | 1.14.0, `36213249…` | **1.15.0**, `8089739da0f5f77318a0b2eac8b268b2ca8b740f5b2f49ce74ec2430efacebdb` |
| `sg3_image.py` | `acd42ba6…` | `82fd93247ad8c80c6a579a67f078564ca9355f4be57db7018c5065359ea68736` |
| `build_pipeline.py` | `744803eb…` | `381aa68dfeae6c41123cb4a961916bbd1428688dfbbbdec2a94933cfdb7ce993` |
| `candidate_run.py` | `9bd8de7e…` | `e1eb580067fe6bfddf164ef919129f0de2b2778251fb25b1790c38b61c6b6bfa` |
| Pinned files | 15 | 15; the other 12 unchanged |
| Policy | 1.5.8, `c83a10ba…` | the same, inert |

- Verifier 1.14.0 is superseded; going back to any earlier sequence is refused, and tested. **No workflow change was needed.**
- **For the review:** the three files above, `producers.py` and `gcp.json`. A change of the anchor is a change of the whole gate (doc 80 §5).

## 7. Global progress

**About 45% (44.8), unchanged**, by the rules of doc 82 §8: N3 and N10 are not items of the metric, and stage E stays at 13 of 20. Those 13 were earned with 1.14.0. The metric does not lower them for a change of verifier, so it does not show the pending validation of §5.

## 8. Next, each with its own authorization

1. Review and merge of this pull request.
2. The short validation of §5. It can include N12 and the attempt number in the name of the evidence file, if the owner wants a single change; N12 changes the driver and the second one needs a workflow change by the owner.
3. R1 stays blocked: it also waits for the direction of DuckDB (docs 83 and 84), the build record of ADR 0020 and the validation above.
