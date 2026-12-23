# 90. Container output, swap, exact command and layer lists: verifier 1.14.0, anchor sequence 14

Status: **implemented offline, merged in PR #69 as `98005bc`**. Authorized by the owner on 2026-12-23 (doc 05, "N1, N2, N6 and N7"), from `main` `670cfca`. Implements four findings of [doc 88](88-image-and-isolation-review.md).
Policy 1.5.4, the workflows, the recipes, approvals (disabled) and grants (none) are unchanged. **Rule A stays in force. R1 stays blocked.**

Labels: [M] measured or read in code; [H] hypothesis.

## 1. What changed

New module `container_run.py`, pinned by the anchor. It is the only place that starts an approved container, in both modalities.

| # | Rule |
|---|---|
| **N1 output** | Both streams are read to the end, so the container never blocks, but only the first and last 64 KB of each stay in memory. Lines broken by the cut are dropped, because half a secret cannot be recognized. The rest is sanitized, stripped of control characters, and printed as `container stdout \| …`, at most 800 lines per stream. **What was cut is stated**, in the log and in `container-output.json` |
| **N1 result** | the exit code is Docker's own. If the output cannot be proven clean it is withheld, and the result stays. Text that claims another result changes nothing |
| **N2 layers** | index, manifest, `manifest.json` and `rootfs` are refused if a key is repeated or in another spelling; if a document is a manifest and an index at once; if its type is not the announced one; if a layer has an unknown type; or if a name appears twice in the archive |
| **N6 swap** | `--memory-swap=4g`, equal to `--memory=4g`: 4 GB and no swap. Any absent, different, unlimited, repeated or additional memory option is refused before the start |
| **N6 machine** | Docker only **warns** and drops the limit when the machine cannot enforce it [M, source]. So the driver asks `docker info` first, and refuses if memory, swap or process limits are not supported |
| **N7 command** | the exact list of arguments goes to `container-command.json` **before** the start, and the same list is executed. If it cannot be written, nothing starts |
| **N7 secrets** | the command must have the reviewed form, argument by argument. An `--env`, for example, is refused, not recorded. The job's secrets are not passed to Docker's client either |

- **Timeout or cancellation** now ends the run with a clear code, after publishing what there was. Before, a timeout ended in an unhandled error.
- **Live log:** the output now appears when the container ends, not during the run.

## 2. Found by the tests, and fixed

Some texts make the existing sanitizer very slow: one line of 128 KB with `a-` repeated had not finished after 12 seconds. A container could have used that to hold the job.
Lines over 1,000 bytes are now removed whole before sanitizing, with their size stated. The worst case measured is about 5 seconds.

## 3. Tests

New `tests/test_gate_container_run.py` (34) and `tests/test_gate_sg3_layers.py` (14). The anchor and GATE-PIN tests were extended to sequence 14.

| Subject | Result [M] |
|---|---|
| 330 MB of output from a real process | read whole; under 3 MB of memory; exit code kept |
| GitHub commands, terminal codes, other line separators, random bytes | no line of the log starts with text of the container |
| Secrets: known, by form, over several lines, and at every position of the cut | none appears, not even in part |
| Sanitizer, evidence file or log failing | same exit code |
| 23 incompatible memory settings; 12 answers of a machine without support | refused before the start |
| 20 other forms of the command | refused, not started and not recorded |
| Two layer lists in a manifest, 25 combinations; index, `manifest.json` and configuration alike | refused |
| Real manifest and configuration of the probe's base | accepted |

- Deliberate defects, with the hashes recomputed: **53 of 53 caught**. A first round showed one missing test, added, and two redundant conditions, removed.
- Full suite: 1,838 tests, no failure, 8 skipped, 1 expected failure.
- **Not shown:** the behaviour of Docker itself. No container was run.

## 4. The probe's base image

Read from the public registry on 2026-12-23, manifest and configuration only, by digest and with both digests checked. **No layer was downloaded** [M].

| Item | Value |
|---|---|
| Image | `cgr.dev/chainguard/python@sha256:e4f5806c…`, linux/amd64 `sha256:4bdbf006…`, configuration `sha256:ee445c99…` |
| User | `65532`; the probe's recipe replaces it with `10001` |
| **Volumes** | **none** |
| Entry point | `/usr/bin/python`; no command, health check, build trigger or stop signal |
| Variables | `PATH` and `SSL_CERT_FILE` only |

SG3 accepts this configuration. The risk noted in doc 87 §2 is closed.

## 5. Effect on the chain of trust

| Item | Before | Now |
|---|---|---|
| Anchor `security/trust/gcp.json` | sequence 13, version 1.12.0 | **sequence 14, version 1.13.0** |
| Verifier | 1.13.0, `e2a5f36f…` | **1.14.0**, `36213249fe21d97f0fc1e57d57e10342f262038cc78e184c7e613fb97c14428d` |
| `container_run.py` | — | **new**, `42538e58263a1d90e39ca6c1e8c97888303cd71378fb2129f65340a3069efc10` |
| `candidate_run.py` | `f70ce4a5…` | `9bd8de7e101af646f99030525c30f67b8ad11f01a8111d7a147b9d15e365d812` |
| `sg3_image.py` | `cc894a3b…` | `acd42ba6092428a8c58fd6df97928e6c720ee11b3aabebd9727f3fff7ef8bfb6` |
| Pinned files | 14 | **15**; the other 12 unchanged, `candidate.yml` included |

- Verifier 1.13.0 is superseded; going back to any earlier sequence is refused, and tested. **No workflow change was needed.**
- The window PR and the closing PR of doc 85 become anchors 15 and 16.
- **For the review:** the three files above, `producers.py` and `gcp.json`. A change of the anchor is a change of the whole gate (doc 80 §5).

## 6. Risk for the probe

If GitHub's machine does not report support for the swap limit, the run is refused after approval 2, before the container starts. That would be the control working, but it would
end the campaign. It is expected to be supported on `ubuntu-24.04` [H].
