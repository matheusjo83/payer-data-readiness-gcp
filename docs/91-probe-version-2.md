# 91. Probe version 2, its outside checker, proxies and the slow sanitizer

Status: **implemented offline, merged in PR #70 as `f2cef71`**. Authorized by the owner on 2026-12-23 (doc 05, "Probe version 2"), from `main` `98005bc`. Resolves N8 of [doc 88](88-image-and-isolation-review.md) with the criteria of
[doc 89](89-probe-isolation-criteria.md). **The window is not opened here.** The gate, the policy, the anchor, the workflows and the Dockerfile are unchanged. **Rule A stays in force. R1 stays blocked by N3.**

Labels: [M] measured or read in code; [E] estimate; [H] hypothesis.

## 1. How the probe tells a restriction from another error

Version 1 took any error as proof. Version 2 gives one of three results for each criterion:

| Result | Requires | Exit code |
|---|---|---|
| `applied` | all of: the kernel declares the restriction; the forbidden action failed with **the one error** that restriction gives; a **control** showed that the same action works where it is allowed | 0, only if all are applied |
| `not_applied` | the restriction is absent, and that was seen | 10 |
| `inconclusive` | anything else: another error, a missing file or module, a timeout, a crash, a control that failed. The cause is named | 11 |

Python, Docker and signals use other codes (1, 2, 125 to 137), so a probe that did not run is not mistaken for any of these.

| # | Forbidden action, and the only error accepted | Control |
|---|---|---|
| IS.1 | change to user 0 and to group 0: `EPERM` | the same calls, to 10001, work |
| IS.2 | give a file to user 0: `EPERM` | giving it to 10001 works |
| IS.3 | — (declaration, seen by three ways) | write, read back and delete |
| IS.4 | run a program: `EACCES`; map it as code: `EPERM` | the same program runs, and is mapped, from the image; the copy is identical and has execute permission |
| IS.5 | write past 64 MB: `ENOSPC` | 60 MB fit; the space given back can be used again |
| IS.6 | create a file in five folders: `EROFS` | creating a file in `/tmp` works |
| IS.7 | create a file in each mounted folder: `EROFS`, `EACCES` or `EPERM` | `/tmp` is among those that can be written |
| IS.8 | TCP, UDP and IPv6 to the outside: `ENETUNREACH`, or `EADDRNOTAVAIL` in IPv6, **at once** | a connection inside the container works, and a closed port gives another error |
| IS.9 | create more than 512 processes: `EAGAIN` | the counter of this control group shows that it refused, not another limit |
| IS.11 | — | the detector is shown to see two planted proxies |

- **"At once" in IS.8:** the attempt does not wait. Only the local kernel can answer immediately; if there is a route, the attempt starts, and the result is `not_applied`. A router's "unreachable" is therefore not proof.
- Each attempt runs in its own process, with a time limit, so one that hangs or succeeds does not affect the others.

**Changes to doc 89, for the owner's review:**

1. **IS.8 no longer tries to resolve a name.** The accepted triage of CVE-2026-5435 relies on the probe not doing so. UDP to port 53, the way a name would be resolved, is tried instead.
2. IS.1, IS.2, IS.4 and IS.9 gained attempts that doc 89 did not ask for. None was removed.

**Triage:** four justifications described version 1 ("reads no file", "takes no argument", "writes only one line", "parses no number") and one was made more exact. The texts were corrected; the findings, classes, versions and
official records are the same, and the conclusions hold: a test runs all criteria and shows that no XML, SQLite or `ctypes` module is loaded.

## 2. IS.10: checked from outside

`tools/evidence/probe_check.py` reads the published files and the job's log, offline. It is not part of the gate and approves nothing. It requires:

- the recorded command equal, argument by argument, to that of the reviewed driver, for that image, run and attempt;
- an output complete, not cut and not withheld, whose size matches its lines, with nothing on the error output;
- the log saying the same as the files: command, lines and exit code;
- each criterion once, in order, and a summary and exit code that agree;
- optionally, the same lines in the other execution (rule 5 of doc 89).

It uses the same three results.

## 3. N9: proxy variables

**Cause, now read in Docker's source** [M]: `docker run` adds up to ten variables from the `proxies` section of its own configuration file: `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`, `FTP_PROXY` and `ALL_PROXY`, in
capitals and in small letters. It does **not** copy them from the environment of the machine, and they do not appear in the command.

**What the run will show (IS.11):** the probe reads the environment the kernel gave to its process, not Python's copy. It fails on any name ending in `proxy`, in any spelling, and on any name beyond the four expected.
Only names are shown, never values, because a proxy address can contain a password. Before that, it starts itself with two planted proxies and must see both; otherwise the result is `inconclusive`.

**If one appears:** the campaign stops. The correction would be to give Docker's client an empty configuration folder. That changes the driver and needs its own authorization.

**Limit:** the absence is shown for the two executions of the campaign, on those machines. It is not a guarantee for every later run.

## 4. N10: the slow sanitizer (assessment only, nothing implemented)

Time to clean the text of one error, on the owner's machine [M]:

| Text | 8 KB | 16 KB | 64 KB, the most that is read |
|---|---|---|---|
| Normal messages, paths, compiler options, base64 | — | 0.02 s | about 0.1 s |
| `a-a-a-…` in one line, the worst found | 2.5 s | 9.1 s | **145 s** |

| Question | Answer |
|---|---|
| Can it change a decision? | **No.** It runs only after the refusal is decided, and its text is only shown. No path returns from it to an approval |
| Can it exceed the job's limit? | **No.** Only the last 64 KB are read, and the first error ends the run. 145 s is about 1% of the 240 minutes; perhaps 5 to 7 minutes on a slower machine [E] |
| Can it affect the container? | No. The container's output has its own limit; its worst case took 5 s for each stream [M] |
| Can it affect the cleanup? | No. It is a separate step that always runs |
| Who controls the text? | **Correction to doc 88:** not only pinned tools. When a `docker build` fails, its error text includes the output of the recipe's own steps. The probe has none; **R1 compiles code**, so its text can get there |
| Does it block the probe? | **No** |

**Recommendation:** no change now. Correct it in the same gate change as N3, before R1: remove lines above 1,000 bytes before cleaning, as the driver already does. A separate change would cost a new verifier, anchor and review for no
gain in safety. Rewriting the slow expression is not recommended: it is shared by all evidence, and an error there could let sensitive data through.

## 5. Tests

| What | Result |
|---|---|
| New tests | 30, with hundreds of cases. A model of the container is changed one piece at a time |
| Restrictions removed | each seen as `not_applied`, in all ten criteria |
| Controls broken, files absent or malformed, modules absent, unexpected exceptions | never `applied` |
| 24 different errors in place of the right one, for each forbidden action | only the right one gives `applied` |
| Real kernel, private namespaces, ordinary user | IS.4, IS.5, IS.6 and IS.8 pass with the restriction and fail without it. Skipped in CI, where such namespaces are not allowed |
| Outside checker | the real driver writes the files, with a fake client; altered commands, files, logs and exit codes are refused |
| Deliberate defects in the probe and the checker | **88 of 88 caught**. A first round caught 79; the missing tests were added |

The tests found one real defect while it was being written: the probe took "try again" for "there is a route". Corrected.

**Not shown:** the probe inside Docker. No image was built and no container was run. IS.1, IS.2, IS.7, IS.9 and IS.11 were seen passing only in the model.

## 6. Effect on the chain of trust

| Item | Now |
|---|---|
| Verifier | **unchanged**, 1.14.0, `36213249fe21d97f0fc1e57d57e10342f262038cc78e184c7e613fb97c14428d` |
| Anchor | **unchanged**, sequence 14; the 15 pinned files are the same |
| Policy, Dockerfile | unchanged: 1.5.4; `6af6e1df…`, so the build authorization stays valid |
| `candidates/probe-b2/probe.py` | `edf842cbdaf7e972f4b693c2a0b132140ec849cb946c68c42e59cac32673c3e9`, bound by `inventory.json`, which the gate compares with the image built |
| Image ID | will differ from that of the earlier campaign |

The probe is a candidate, not part of the gate. A new anchor would have no change to protect. The window PR and the closing PR stay anchors 15 and 16.

**For the review:** `probe.py`, the triage texts and `probe_check.py`.
