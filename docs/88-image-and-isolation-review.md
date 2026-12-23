# 88. Preventive review: image configuration and container isolation

Status: **findings only; nothing here is implemented or authorized**. Made on 2026-12-23 with the change of doc 87, by reading the gate's code and Docker's public source, and with
synthetic archives. No container was run. Labels: [M] measured or read in code; [H] hypothesis.

## 1. Findings

| # | Finding | Effect | Recommendation | When |
|---|---|---|---|---|
| **N1** | The container's output goes directly to the public GitHub log, without the sanitizer and without a limit [M] | an image could write lines that GitHub reads as commands, false messages, or a very large log [H]. The approved image was reviewed, which reduces the risk | capture the output, limit it, and print it through the sanitizer | **before R1**; preferably before the probe |
| **N2** | SG3 also reads the manifest and the other keys of the configuration with exact spelling. A manifest with `layers` and `Layers` listing different layers **passes** [M] | SG3 could examine layers other than those Docker loads. Docker should refuse them, because their digests differ from the configuration [H]. The archive comes from the pinned builder, in the same job | the rule of doc 87 §3 for `layers`, `rootfs`, `architecture`, `os` and the index | before R1 |
| **N3** | SG3 neither refuses nor records health check, environment variables, entry point, and stop signal [M] | a health check runs one more command, inside the same isolation. A variable such as `LD_PRELOAD` changes what runs. The person who approves does not see them | record them in the evidence and in the approval summary; add `--no-healthcheck` | before R1 |
| **N4** | Group zero is accepted, written (`10001:0`) or implied (`10001` without an entry in the image) [M] | none in execution: `--user` fixes the group too | refuse only the written form, if wanted | optional |
| **N5** | `/tmp` is not the only writable place: Docker always adds `/dev/shm`, 64 MB, with noexec, nosuid and nodev [M, source], and `/dev/mqueue` [H] | memory only, private to the container, nothing can be executed there | expect them in the probe (doc 89); consider `--ipc=none` later | probe |
| **N6** | No `--memory-swap`: Docker allows the same amount again in swap, if the machine has it [H] | 4 GB may become 8 GB. Not a leak | `--memory-swap=4g` | with the next change of the driver |
| **N7** | The exact `docker run` command is not in the published evidence: the driver returns it, but nobody writes it [M] | the options are proved by the pinned code and by the probe from inside, not by a record of the run | write it to the evidence | with N1 |
| **N8** | The present probe accepts **any** error as proof of no writing and no network [M]. A timeout, or simple lack of permission, also passes | weak evidence of isolation | doc 89 | probe |

## 2. Reviewed, without a finding

| Item | State |
|---|---|
| Exposed ports | no effect without a network |
| Build triggers of the image (`ONBUILD`) | act only on images built from it; the final image is what is checked |
| Files with setuid in the image | no effect: no new privileges, no capabilities |
| `/etc/hosts`, `/etc/hostname`, `/etc/resolv.conf` | mounted read-only together with the image [M, source] |
| Options from the candidate | none: its specification has no field for them, and tests refuse one |
| Seccomp and AppArmor | Docker's defaults, not disabled by any option. The probe should confirm seccomp |

## 3. Recommendation

One change before the probe's window, with **N1 and N7**, and **N6** in the same file. N1 is the only one in which text from a container leaves the isolation, and the probe is the
first run with the new gate. N2 and N3 can follow before R1. The alternative, all after the probe, saves one anchor change now, but the probe would then validate a driver that is about to change.
