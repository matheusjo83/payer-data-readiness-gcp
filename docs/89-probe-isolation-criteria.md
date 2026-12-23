# 89. Operational proof of the isolation: criteria for the next probe run

Status: **criteria only, fixed before the run**. The probe's code is not changed here. Prepared on 2026-12-23 at the owner's request, for step 3 of doc 85.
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
| **IS.8** | Network | the only interface is `lo`; no IPv4 or IPv6 route except those of `lo` | connections to `192.0.2.1` and `2001:db8::1` fail **at once**, with `ENETUNREACH` (or `EADDRNOTAVAIL` in IPv6); name resolution fails | timeout or refused connection: both can happen with a network |
| **IS.9** | Limits | `pids.max` 512; `memory.max` 4 GB; the swap limit is recorded without judging (doc 88, N6) | — | — |

## 2. Rules

1. The probe writes **one line of JSON** with the value read, the error obtained and the result of each criterion, not only "true". It ends with zero only if IS.1 to IS.9 pass.
2. **Anything not read counts as failed**: absent file, unknown format, unexpected exception.
3. The expected values are written in the probe from this document, not read from the driver. A test compares the two.
4. Before the run, offline: each criterion is made to fail in a test, with simulated files and errors. A criterion without this test does not count.
5. The line appears in the log of both executions of the campaign (doc 81 §9, attempts 1 and 3), and must be equal in both, except for values that name the machine.
6. **One failure, or a result not foreseen here, stops the campaign**: no automatic retry and no change of criteria afterwards. The result is recorded as it came.
7. `/dev/mqueue` in IS.7 is expected, not certain. If it is absent, IS.7 still passes; if any place outside the list is writable, it fails.

## 3. What the run will prove, and what it will not

- **Will:** that Docker, on that GitHub machine, applied the options of the pinned driver to that container.
- **By inference:** the same for other candidates, because both modes use one constant and the driver is pinned by the anchor. R1 should repeat IS.1 to IS.9 if its own image allows it.
- **Will not:** refusals by SG3 of root users and volumes. They stay offline evidence, because showing them would need an unsafe image in `main`.
- **Will not:** absence of flaws in Docker or in the kernel, or that `nodev` and `nosuid` act: without privileges, neither can be tried. Only their declaration is checked.

## 4. What it needs, not authorized here

| Item | Where |
|---|---|
| Probe version 2, with IS.1 to IS.9 and the tests of rule 4 | window PR. The Dockerfile does not change, so its authorization in the policy stays valid; the image ID changes |
| Check that the base declares no volume (doc 87 §2) | window PR, before asking for the first approval |
| Decision on N1, N6 and N7 (doc 88 §3) | before the window PR |
