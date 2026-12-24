# 99. Probe version 4: a health check that does not run, and values the approver does not see

Status: **merged in PR #78 as `cf10720`; all its criteria met in operation on 2026-12-24 ([doc 103](103-policy-1-5-11-window-e-closed.md))**; kept as written, except for the limit below §1's table. Policy 1.5.9 authorizes the recipe ([doc 100](100-policy-1-5-9-probe-recipe.md)). Authorized by the owner on 2026-12-24 (doc 05, "Probe version 4"), from `main` `d21476f`. Synthetic data only. No window, grant, dispatch, build, container or GCP operation.
Policy 1.5.8, anchor sequence 20, verifier 1.16.0, the workflows and the triage are unchanged. **The recipe is ready but not yet in its place (§3). R1 stays blocked.**

Labels: [M] measured or read; [E] estimate; [H] hypothesis.

## 1. What it shows

IS.1 to IS.11 stay as they were. Four criteria are new:

| # | Property | Positive control | What makes it fail |
|---|---|---|---|
| **HC.1**, inside | the declared health check does not run | the probe starts **the very command of the recipe** by hand, and it leaves its mark in `/tmp`; a child process sees its parent as another process | the mark, or any other process, at any moment of 10 s. The check is declared for once a second |
| **HC.2**, outside | the health check is declared in the image, kept in the evidence, and disabled | the text belongs to this image and recipe, is the same in both jobs, and the exact command with `--no-healthcheck` was executed (IS.10) | not declared, declared otherwise, or shown otherwise |
| **EV.1**, outside | `PDR_PROBE_NOTE` is named and its value hidden | the variable was in the container **with that value** (IS.11). The same search finds a value that is shown | the value in any published file or in the log, also reversed, in hexadecimal or in base64 |
| **EV.2**, outside | `PATH`, `SSL_CERT_FILE` and `TZ=UTC` are shown exactly | they were in the container with those values (IS.11) | one hidden, changed or absent |

So no result depends only on a message being absent. A control that fails gives `inconclusive`, never `applied`.

**Limit of HC.1 and HC.2.** This evidence shows that the check is declared, works, was disabled by the option and was not seen running. **It does not show that Docker would have run the check without the option** ([doc 100](100-policy-1-5-9-probe-recipe.md) §4).

HC.1 also notices a check that ran before it: the mark is never deleted by the check itself, and it is looked for before the control.

## 2. The IS criteria are preserved

- Of the 60 definitions of version 3, **56 are the same text**, with all ten IS functions, their controls and limits [M]. A test fixes their hash.
- The other four are the version number, the table of criteria, the start of the program, and the list of the image's own variables.
- **IS.11 keeps its rule**: only the variables of the image, with their exact values, and those Docker always adds. The image now declares two more, so the list has two more names.
- The evidence of versions 2 and 3 is unchanged. The checker reads it only with `--version 2` or `--version 3`, and refuses it for version 4.

## 3. The recipe, held out

```dockerfile
FROM cgr.dev/chainguard/python:latest@sha256:e4f5806c31dcca9ad007ed4a938c2631db164e0e8947a20e086607ca772c668f
COPY probe.py inventory.json /opt/probe/
ENV TZ=UTC PDR_PROBE_NOTE=synthetic-note-never-shown
HEALTHCHECK --interval=1s --timeout=5s --retries=1 CMD ["/usr/bin/python", "-I", "/opt/probe/probe.py", "--health"]
USER 10001
ENTRYPOINT ["/usr/bin/python", "-I", "/opt/probe/probe.py"]
```

**It is not in `candidates/` yet.** The `images` check judges a recipe by the policy already on `main`, and policy 1.5.8 authorizes only the present one. Putting it there now would give `build_not_authorized`, correctly. The same order was followed in docs 72 and 73: first the policy, then the file.

- Two lines more than the present recipe; same base, already authorized for a pull. SG2 finds nothing to block or review.
- The policy in force refuses it. With only its hash changed, the policy accepts it, and one byte more is refused [M].
- Until then, `main` has version 4 of the program with the old recipe. **That pair cannot run**: there are no grants and approvals are off. If it did, IS.11 would be inconclusive, because the two variables would be absent.

| File | SHA-256 |
|---|---|
| Recipe above | `e5ad103f18a95d29eadf2a07730007315ce16f4e9b910e9b2b0561c4fb812ff7` |
| `candidates/probe-b2/probe.py`, version 4 | `d06603eb89c51c38939ccb71474d98c99c348e992d7f91190424d7deb4ac3989` |
| `candidates/probe-b2/inventory.json` | `eb18443947b957fc331b29e64dc48035718d13e1dbcc7a2f35c90ad067139c40` |
| `tools/evidence/probe_check.py` | `82902576c3230511ee55e704047246dab8443e656ce697c016df7747089f7389` |

## 4. What the approver must see

Exactly this, in `summary.txt` before approval 2, and the same in `what-runs.txt` after it. The digests come from the build. A test compares it with what the real gate writes for a synthetic image with this configuration.

```
--- What the container will run (from the image's configuration, exact, in JSON text) ---
Image ID: sha256:<digest>  Config: sha256:<digest>  SG3 result: <digest>
Entry point: ["/usr/bin/python", "-I", "/opt/probe/probe.py"]
Command: []
Runs: ["/usr/bin/python", "-I", "/opt/probe/probe.py"]  in "/"
User: 10001:10001, fixed by the gate; the image declares "10001"
Health check: DISABLED by the gate (--no-healthcheck). The image declares: ["CMD", "/usr/bin/python", "-I", "/opt/probe/probe.py", "--health"]  Interval=1000000000  Timeout=5000000000  StartPeriod=0  StartInterval=0  Retries=1  (times in ns, 0 is Docker's default)
Shell: default  Stop signal: default  Stop timeout: default
Variables of the image: 4
  PATH = "/usr/local/sbin:/usr/local/bin:/usr/bin:/usr/sbin:/sbin:/bin"
  SSL_CERT_FILE = "/etc/ssl/certs/ca-certificates.crt"  <- ATTENTION, can change which code or certificates are used
  TZ = "UTC"
  PDR_PROBE_NOTE = hidden: not classified as safe to show
Not from the image: Docker adds HOSTNAME and HOME, PATH if absent, and proxy variables if its client on the machine has them (doc 88, N9).
The absence of ATTENTION is not a guarantee.
```

The base's part comes from its signed configuration, kept in the repository (doc 73). That the builder writes the health check in this form is [H]; another form is a stop.

## 5. The consolidated revalidation: one run, two approvals, no re-run

**Not authorized.** It replaces the plan of doc 98 §6 and serves verifiers 1.15.0 and 1.16.0 together.

| Step | Content | Who |
|---|---|---|
| 1 | Merge of this pull request | owner |
| 2 | Policy 1.5.9, **anchor 21**: the recipe's hash replaces the old one. Approvals stay disabled, no grant | agent; owner merges |
| 3 | The recipe goes to `candidates/`, byte for byte | agent; owner merges |
| 4 | Window: new database less than 24 h old, triage of any new advisory, R1's entries out, approvals on, four scanner grants of at most 24 h, **anchor 22** | agent; owner merges |
| 5 | One dispatch of `probe-b2` on the merged commit | bot, when authorized |
| 6 | **Approval 1**, `build`: `build probe-b2 run <run> attempt 1` | owner |
| 7 | The agent compares `summary.txt` with §4 and gives the result | agent |
| 8 | **Approval 2**, `execute`: `approve <image ID> run <run> attempt 1` | owner |
| 9 | Files saved in two copies; `probe_check.py` with `--summary` | agent |
| 10 | Closing, whatever the result: approvals off, no grant, R1's entries back, **anchor 23** | agent; owner merges |

Steps 2 and 3 cannot be one pull request, for the reason in §3. Doing step 2 together with step 4 would save one anchor change, but the recipe would then be merged after the window opened, against doc 95 §3. Not recommended.

**Judged:** GP.1 to GP.4; IS.1 to IS.11; HC.1, HC.2, EV.1, EV.2. V2.5 passed already and is not repeated; V2.3 stays not passed. All in attempt 1, so the name of the evidence file does not conflict and nothing is deleted.

**Stops at once, without a retry or a re-run,** in the cases of doc 89 §5, and also if:

- the text differs from §4 in one character, apart from the digests: then approval 2 is **not** given;
- the image ID is one of an earlier campaign, or the probe does not declare version 4;
- HC.1, HC.2, EV.1 or EV.2 is not `applied`;
- the window's last start passes with an approval still to give.

**Schedule.** The official records expire on 2026-12-30 14:16Z; after that they must be read again. The new database may need new triage entries first (doc 92 §7). It was not looked at here.

## 6. Tests

- New `tests/test_probe_v4.py`, 30 tests. The model of the older tests now has time, processes and a health check that Docker could start; their number is the same.
- **Real processes, without Docker or a namespace:** the probe's own file, really started once a second by another process, is seen; not started, it is not. Each sign was tried alone.
- **Real gate:** SG3 and the approver's text run on synthetic images with this configuration, and with 8 other configurations. A gate altered to show the value is noticed.
- Full suite: **2,026 tests**, no failure, 8 skipped, 1 expected failure [M]. Deliberate defects in the probe, checker, gate and recipe: **52 of 52 caught**, with a passing control [M]. The first round left four, all gaps in the tests, now closed.

**Not shown:**

- the probe in Docker, and this recipe in the real builder;
- **that Docker would have run the check without the option.** That is Docker's documented behaviour [H]. Showing it would need a second container with another command, which the gate refuses by design. What will be shown is that the command is declared, works, and did not run.

## 7. Global progress

**About 45% (44.8), unchanged**, by the rules of doc 82 §8: offline preparation earns nothing.

## 8. Next, each with its own authorization

1. Review and merge of this pull request.
2. Steps 2 and 3 of §5, offline; then the window.
3. R1 stays blocked: it also waits for this revalidation, the direction of DuckDB (docs 83 and 84) and the build record of ADR 0020.
