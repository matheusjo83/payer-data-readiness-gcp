# 86. SG1 refusal list and temporary area: verifier 1.12.0, anchor sequence 12

Status: **draft PR, implemented offline**. Authorized by the owner on 2026-12-23 (doc 05, "Generic gate PR"), from `main` `882d61c`. Step 1 of doc 85.
Policy 1.5.4, the workflows, the recipes, approvals (disabled) and grants (none) are unchanged. **Rule A stays in force; rule B and the new inventory are not implemented. R1 stays blocked.**

**Update 2026-12-23:** merged as `b5979c4` (PR #67). The two gaps of §5 are closed offline in [doc 87](87-sg3-user-and-volumes.md) (draft PR).

Labels: [M] measured; [H] hypothesis.

## 1. SG1 names what it refused

Before, a refusal said "2 unique". Now, after the refusal, the public log shows up to 200 findings:

```
sg1-refusal: pdr.sg1-refusal-list/1.0 authorizes=false findings=1 shown=1
sg1-refusal: critical_present | CVE-2026-0001 | libsynth | 1.0 | Critical | not listed as exploited
```

| Rule | How |
|---|---|
| The decision does not change | the list is built from the finished result. Any error in it is dropped, and the refusal stays with the same text |
| Nothing hostile | id, package and version must match strict patterns; if not, the **whole** field becomes `<invalid>` and still counts. `::` and `##[`, which GitHub could read as commands, never appear. Each line then goes through the evidence sanitizer, which knows the job's secrets |
| Limited | 200 lines; the real total is always shown; exploited first, then Critical |
| No authority | own schema, `authorizes: false`; SG4 refuses it as a record. A result that passes has no list, so its content does not change because of it |
| Not published as evidence | log only. A refused build still publishes no record, no output and no approval text |

"Not listed as exploited" means that the scanner's data does not say so; it is not a guarantee. Reasons without a finding (an incomplete scan, for example) stay in the refusal message, as before.

## 2. Temporary area

Two options were added to the container that runs an approved image:

`--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m,mode=0700,uid=10001,gid=10001` and `--user=10001:10001`

- **Kept:** no network, read-only image, no capabilities, no new privileges, 512 processes, 4 GB of memory (the 64 MB count in it).
- **`--user` was not in the design of doc 81.** It restricts, and has two reasons: the area belongs to exactly the user of the process, and execution without root no longer depends only on
  what the image declares (§5). All present recipes already use 10001.

## 3. Tests

New `tests/test_gate_refusal_list_tmpfs.py`, 32 tests; the anchor and GATE-PIN tests were extended to sequence 12.

| Subject | Result [M] |
|---|---|
| Old and new SG1 on 6,000 random inputs (4,844 refused, 1,156 passed) | same decision, reasons and evidence in all; only the list is new |
| List broken in 10 ways, or with a closed or broken output | same refusal |
| Critical or exploited findings with entries that claim "not affected", "not relevant" or "case 3" | blocked |
| 23 hostile values in each field: line breaks, terminal codes, GitHub commands, links with passwords, other types | none reaches the log |
| The list, or a refused result, presented to SG4 as SG1 evidence, also with a record rebuilt to name it | refused |
| A list added to a valid SG1 record | refused as altered |
| The whole `docker run` command | equal to the reviewed one, option by option |
| 16 relaxations in the driver: root, network, writable image, `exec`, 4 GB, a host folder, privileged mode, others | all refused by the first step of the workflow |
| The options given to the Linux kernel, in a private namespace | a program does not run; 60 MB fit and 70 MB do not; mode 0700 |

- Deliberate defects in the new code, with the hashes recomputed: **30 of 30 caught**. A first round left two gaps; the tests were completed for them.
- Full suite: 1,769 tests, no failure, 8 skipped, 1 expected failure.
- **Not shown:** that Docker applies the options. No container was started. The first authorized run of the probe will show that the command is accepted and the probe still passes.

## 4. Effect on the chain of trust

| Item | Before | Now |
|---|---|---|
| Anchor `security/trust/gcp.json` | sequence 11, version 1.10.0 | **sequence 12, version 1.11.0** |
| Verifier | 1.11.0, `b7443a03…` | **1.12.0**, `88e72355a1126113fa4c67314b675871225c5baa95c6e86f1d01d20621490e57` |
| `sg1_inspect.py` | `fd585862…` | `0bcc2e3180ccd303a1075b4d87082f21f89b248d0e2dd556e1ebca0bc91b6c85` |
| `build_pipeline.py` | `952c5e99…` | `744803eb8c26dd95e7747d499394ae21ba04fdfe52ae22ad7b20cbff647b7f3a` |
| `candidate_run.py` | `b2bac772…` | `f70ce4a5b10d74ff68c3a18b1ea624867896ff096954d8f20097c4472bcea1a6` |
| Other 11 pinned files, `candidate.yml` included | — | unchanged |
| Policy 1.5.4, approver, environment, modality | — | unchanged |

- In the verifier itself only two files changed: the version number and the list of pinned hashes. SG4, SG5, the policy and the trust code are the same.
- Verifier 1.11.0 is now superseded. Going back to sequence 11 or earlier is refused as a rollback, and tested.
- **No workflow change was needed:** the workflow holds no hash; it compares the files with the anchor.
- An approval or record made with verifier 1.11.0 is no longer valid. None is pending.
- **For the review:** a change of the anchor is a change of the whole gate (doc 80 §5). The four files to read are the three of the table and `producers.py`.

## 5. Found on the way, not changed

| # | Finding | State |
|---|---|---|
| 1 | SG3 refuses an image of user `0` or `root`, but not other spellings such as `0:0` or `root:root` [M] | without effect at execution now, because `--user` is fixed. SG3 itself should still refuse them |
| 2 | SG3 does not look at volumes declared by the image [M]. Docker creates a writable folder for each, even with a read-only image, and programs could run from it [H] | **open**. It existed before this change. No present recipe declares a volume; whether a base image does was not checked |

Both need a new blocking rule in SG3, which was not authorized here. **Recommendation:** a small separate change before the probe's window, so that the anchor moves once more
before a run and not after it.

## 6. Next

1. Review and merge by the owner.
2. Decision on §5.
3. Window PR, then the probe run (doc 85 §4), each with its own authorization.
