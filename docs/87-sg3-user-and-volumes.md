# 87. SG3 refuses unproven users and declared volumes: verifier 1.13.0, anchor sequence 13

Status: **draft PR, implemented offline**. Authorized by the owner on 2026-12-23 (doc 05, "SG3 user and volumes"), from `main` `b5979c4`. Closes the two gaps of doc 86 §5.
Policy 1.5.4, the workflows, the recipes, `--user=10001:10001`, approvals (disabled) and grants (none) are unchanged. **Rule A stays in force. R1 stays blocked.**

**Update 2026-12-23:** merged as `670cfca` (PR #68). The probe's base declares no volume (doc 90 §4), and the anchors of §5 moved by one with doc 90.

Labels: [M] measured or read in code; [H] hypothesis. Other findings of the review are in [doc 88](88-image-and-isolation-review.md); the criteria for the next probe run in
[doc 89](89-probe-isolation-criteria.md).

## 1. User

SG3 no longer lists what is forbidden. It accepts one form, whose meaning needs nothing from the image: **`UID` or `UID:GID`, plain decimal, UID from 1 to 2147483647**.

| Declared | Result | Why |
|---|---|---|
| nothing, empty, `:10001` | refused, `runs_as_root` | Docker uses UID 0 |
| `0`, `00`, `+0`, `-0`, `0:0`, `0:10001`, `root`, `ROOT`, with spaces around | refused, `runs_as_root` | zero or root. Docker reads `00` as zero; older versions also `+0` [M, source] |
| any other name, `nonroot` included; a group by name | refused, `user_not_proven` | it means whatever `/etc/passwd` or `/etc/group` of the image says, and any layer can replace those files |
| `010001`, `0x0`, above the limit, digits of other alphabets, a number instead of text | refused, `user_not_proven` | not certain that every reader understands the same |
| `10001`, `10001:10001`, `65532:65532` | accepted | |

- **Cost:** an image with `USER nonroot`, common in public images, must declare the number instead. All present recipes already do [M].
- **Group zero** (`10001:0`) is not refused: it is not root, and it was not in the authorization. See doc 88.

## 2. Volumes

Any entry in `Volumes` is refused (`volumes_declared`). So is a value that is not an object (`volumes_invalid`). Absent, `null` and `{}` mean none. For each entry Docker creates a writable
folder on the host's disk, even with `--read-only` [M, source]. The check is on the final image, so a volume inherited from the base is seen too.

**Risk for the next probe:** whether the Chainguard base declares a volume is not known; no stored evidence says. If it does, SG3 refuses the probe in the build, after the first approval.
The window PR should check it first.

## 3. The same bytes, read differently

Docker reads the configuration with Go, which ignores letter case in keys and lets the last repeated one win. With `{"User":"10001","user":"0"}`, the old SG3 saw 10001 and Docker would use 0.
Now `config`, `User` and `Volumes`, repeated or in another spelling, are refused, as is a configuration that is not UTF-8. The same words inside labels or variables are not affected.

## 4. Tests

New `tests/test_gate_sg3_user_volumes.py`, 21 tests; the anchor and GATE-PIN tests were extended to sequence 13.

| Subject | Result [M] |
|---|---|
| 31 forms of root; 47 other texts; 9 values of other types | all refused with the expected code |
| 60,000 random users against a model of Docker's reader | none accepted is UID 0 or depends on the image |
| 8,000 random configurations against a model of Go's reader | in all that pass, Go sees the same user and no volume |
| Configuration absent, empty, of another type, in UTF-16, with repeated or respelled keys | refused |
| User changed after the build, in both archive formats | refused: the identity changes |
| Pipeline | refused before any scan; no record |
| The fixed user of the container | kept; its removal is caught |

- Deliberate defects, with the hashes recomputed: **33 of 33 caught**. A 34th showed a condition that did nothing, and it was removed.
- Full suite: 1,790 tests, no failure, 8 skipped, 1 expected failure.
- **Not shown:** the behaviour of Docker itself. The models were written from its public source (moby/sys `user.go`, moby 28.0.4, Go 1.24.0); no container was run.

## 5. Effect on the chain of trust

| Item | Before | Now |
|---|---|---|
| Anchor `security/trust/gcp.json` | sequence 12, version 1.11.0 | **sequence 13, version 1.12.0** |
| Verifier | 1.12.0, `88e72355…` | **1.13.0**, `e2a5f36f42fcfc6c8a52e9c9d9ccd98fe30858862ae5a0da39731db8ca562439` |
| `sg3_image.py` | `39a058b7…` | `cc894a3bf0bf99c21a64f7d7f5171f9588ce3fa615c851fc3296434f69f9a365` |
| Other 13 pinned files, `candidate.yml` included; policy; approver | — | unchanged |

- In the verifier only the version number and the list of hashes changed. **No workflow change was needed.**
- Verifier 1.12.0 is superseded; going back to any earlier sequence is refused, and tested.
- **For the review:** `sg3_image.py`, `producers.py` and `gcp.json`. A change of the anchor is a change of the whole gate (doc 80 §5).
- The window PR and the closing PR of doc 85 become anchors 14 and 15.
