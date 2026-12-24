# 89. Operational proof of the isolation: criteria for the next probe run

Status: **criteria, fixed before the run**. The probe's code is in doc 91. Prepared on 2026-12-23 at the owner's request, for step 3 of doc 85.
**Consolidated on 2026-12-23** after [doc 90](90-container-output-swap-and-layers.md): IS.9 now judges the swap; IS.10 and IS.11 are new; rules 1 and 5 changed; §5 is the whole list for the window.
**Met on 2026-12-23 by probe version 3, in two executions with the same lines** ([doc 96](96-policy-1-5-8-window-d-closed.md)), and on 2026-12-24 by version 4 ([doc 103](103-policy-1-5-11-window-e-closed.md)).
**First run on 2026-12-23** ([doc 93](93-policy-1-5-6-window-c-closed.md)): ten criteria met in one execution, **IS.7 inconclusive**, campaign stopped. The criteria are not changed. [Doc 94](94-probe-version-3-is7.md) says what an `ENOENT` in `proc` needs before it counts as a refusal in IS.7, and makes the probe examine every place.
**Updated on 2026-12-23** with [doc 91](91-probe-version-2.md): the probe's version 2 exists; IS.8 tries UDP port 53 instead of resolving a name; the file `tools/evidence/probe_check.py` checks IS.10.
**Version 4 of the probe** ([doc 99](99-probe-version-4.md)) keeps IS.1 to IS.11 and adds HC.1, HC.2, EV.1 and EV.2. Its image declares two more variables, `TZ` and `PDR_PROBE_NOTE`, so IS.11 expects them too, by the same rule.
They add to GP.1 to GP.4 (doc 81 §9) and V2.5 (doc 79). Labels: [M] measured or read in code; [H] hypothesis.

**Why the present probe is not enough:** it does not look at `/tmp`, the group or the limits, and it accepts any error as proof (doc 88, N8).

## 1. Criteria

Each has two parts: what the kernel **declares** and what **happens** when the probe tries. Both must agree.

| # | Property | Declared, read from `/proc` and `/sys` | Tried | Not enough |
|---|---|---|---|---|
| **IS.1** | User | real, effective, saved and file UID **and GID** all 10001; no supplementary group other than 10001 | changing to UID 0 fails with `EPERM` | UID alone: the image declares 10001 too. **The group shows that `--user` acted**: without it the group would be 0, unless the image has an entry for 10001 [H] |
| **IS.2** | Privileges | the five capability sets are zero; `NoNewPrivs` 1; `Seccomp` 2 | — | — |
| **IS.3** | Temporary area: options | exactly one mount on `/tmp`: `tmpfs`, `rw,nosuid,nodev,noexec`, 65,536 KB, mode 0700, owner 10001:10001 | write, read back and delete a file | options without the attempt of IS.4 |
| **IS.4** | Temporary area: nothing executes | — | a copy of a program that **does** run from the image is refused from `/tmp` with `EACCES`, with its execute permission set | a refusal without showing that the same program runs from the image |
| **IS.5** | Temporary area: limit | — | 60 MB fit; writing past 64 MB fails with `ENOSPC`; the file is deleted | failure by memory limit, or process killed |
| **IS.6** | Read-only file system | `/` mounted `ro` | creating a file in `/`, `/etc`, `/opt/probe`, `/usr` and `/var` fails with **`EROFS`** | **`EACCES`**: it only shows that the folder belongs to root. The kernel gives a different error for each case [M] |
| **IS.7** | No other writable place | list of all mounts | creating a file in each mounted folder works only in `/tmp`, `/dev/shm` and `/dev/mqueue`. No mount comes from a disk folder of the host, except `/etc/hosts`, `/etc/hostname` and `/etc/resolv.conf`, read-only | — |
| **IS.8** | Network | the only interface is `lo`; no IPv4 or IPv6 route except those of `lo` | connections to `192.0.2.1` and `2001:db8::1` fail **at once**, with `ENETUNREACH` (or `EADDRNOTAVAIL` in IPv6); UDP to port 53, the way a name would be resolved, fails in the same way | timeout or refused connection: both can happen with a network |
| **IS.9** | Limits | `pids.max` 512; `memory.max` 4,294,967,296; **`memory.swap.max` 0** | — | a limit absent or `max` |
| **IS.10** | Command and output, from outside | `container-command.json` equals, argument by argument, the command of the reviewed code; `container-output.json` has the same exit code as the log, `ended: exited`, `complete: true` | — | output truncated or withheld in any stream |
| **IS.11** | Environment | only the variables of the image (`PATH`, `SSL_CERT_FILE`) and those Docker always adds (`HOME`, `HOSTNAME`) | — | any other name, a proxy for example (doc 88, N9). Only the names are shown |

## 2. Rules

1. The probe writes **one line of JSON for each criterion**, under 1,000 bytes, with the value read, the error obtained and the result, not only "true". Longer lines would be removed by the driver (doc 90 §2).
   It ends with zero only if IS.1 to IS.9 and IS.11 pass. IS.10 is checked outside, with the published files.
2. **Anything not read counts as failed**: absent file, unknown format, unexpected exception.
3. The expected values are written in the probe from this document, not read from the driver. A test compares the two.
4. Before the run, offline: each criterion is made to fail in a test, with simulated files and errors. A criterion without this test does not count.
5. The lines appear in the evidence of both executions of the campaign (doc 81 §9, attempts 1 and 3), and must be equal in both, except for values that name the machine. A test already shows that lines of this form pass the sanitizer unchanged.
6. **One failure, or a result not foreseen here, stops the campaign**: no automatic retry and no change of criteria afterwards. The result is recorded as it came.
7. `/dev/mqueue` in IS.7 is expected, not certain. If it is absent, IS.7 still passes; if any place outside the list is writable, it fails.

## 3. What the run will prove, and what it will not

- **Will:** that Docker, on that GitHub machine, applied the options of the pinned driver to that container.
- **By inference:** the same for other candidates, because both modes use one constant and the driver is pinned by the anchor. R1 should repeat them if its own image allows it.
- **Will not:** refusals by SG3 of root users and volumes. They stay offline evidence, because showing them would need an unsafe image in `main`.
- **Will not:** absence of flaws in Docker or in the kernel, or that `nodev` and `nosuid` act: without privileges, neither can be tried. Only their declaration is checked.

## 4. What it needs, not authorized here

| Item | Where |
|---|---|
| Probe version 2 (doc 88, N8), with IS.1 to IS.9, IS.11 and the tests of rule 4 | **done offline** (doc 91), in its own PR, before the window PR. The Dockerfile does not change, so its authorization in the policy stays valid; the image ID changes |
| Check that the base declares no volume | **done**: none (doc 90 §4). It holds for that digest only; another base needs a new check |
| N1, N6 and N7 | **done offline** (doc 90); the PR must be merged before the window PR |

## 5. The whole window, in order

| Moment | Condition to continue | Reference |
|---|---|---|
| Before the window PR | PRs of docs 90 and 91 merged, `main` CI green | doc 90 |
| Window PR | new vulnerability database, less than 24 h old; grants for at most 24 h; approvals enabled; anchor 15; official records of the findings still valid (they expire on 2026-12-30 14:16Z) | doc 85 §4 |
| Before the dispatch | merged by the owner; CI green; nothing else merged after it; time left in the window for both executions | doc 85 §4 |
| `build`, approval 1 | GP.1 and GP.2; SG0 to SG3 pass; the user is `10001` and there is no volume in the SG3 record | doc 81 §9, doc 87 |
| `execute`, attempt 1, approval 2 | GP.1 to GP.4; **IS.1 to IS.11**; raw listing of approvals saved | §1 |
| `execute`, attempt 2, approval 3, with the comment of attempt 1 | refused with `approval_not_bound`; no `container-command.json`; listings saved | doc 79 §2 |
| `execute`, attempt 3, approval 4 | runs; IS.1 to IS.11 again; V2.5 decided, saying whether earlier approvals were *listed* or *omitted* | doc 79 §2 |
| After, whatever the result | closing PR: grants removed, approvals disabled, evidence, anchor 16 | doc 85 §4 |

**Stop at once, without a retry,** if: any criterion fails or is absent; the driver refuses with `limits_unsupported` (the machine cannot limit swap), `limits_incompatible` or
`command_unexpected`; the output is truncated or withheld; the image ID differs between jobs; the window ends; or something not foreseen here happens.

Each approval has its own request, with run ID, attempt, environment, purpose and exact comment. V2.3 stays not passed.
