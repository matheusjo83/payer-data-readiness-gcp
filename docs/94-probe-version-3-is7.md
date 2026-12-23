# 94. Probe version 3: IS.7 examines every place and treats ENOENT as no proof by itself (N11)

Status: **merged in PR #73 as `2d5066a`**. Offline. Authorized by the owner on 2026-12-23 (doc 05, "N11"). No policy, anchor, verifier, workflow, recipe or triage change. No window, dispatch, build, container or GCP operation. **R1 stays blocked.**

Labels: [M] measured or read; [H] hypothesis.

## 1. The problem

In the campaign of doc 93, IS.7 was inconclusive because creating a file in `/proc` gave `ENOENT`, and it stopped there. The evidence of that campaign and its **partial** classification do not change.

**The first idea would not have been enough.** Looking at this machine's kernel as an ordinary user [M]:

| Folder | Creating a file | Asking for a file without a name (`O_TMPFILE`) |
|---|---|---|
| `/proc` | `ENOENT` | `EACCES` |
| `/proc/bus`, `/proc/fs`, `/proc/irq`, `/proc/sys` | `ENOENT` | `EACCES` |
| `/sys`, `/sys/fs/cgroup`, `/dev`, `/dev/pts`, `/run` | `EACCES` | `EACCES` |
| thirteen folders mounted read-only, of five types (`9p`, `iso9660`, `ext4`, `tmpfs`, `fuse.snapfuse`) | `EROFS` | `EROFS` |

Docker mounts four parts of `/proc` separately, read-only. They too give `ENOENT` when they are not mounted apart, so the next campaign would probably have stopped at `/proc/bus` [H].

**Why `ENOENT` proves nothing alone:** it is also the answer for a place that does not exist and for a folder that was deleted. In `proc` it comes from looking up the new name, before anyone asks about permission. The second call looks no name up, so the kernel
answers about the right to write. It leaves no file: if it worked, the file would have no name and would vanish when closed.

## 2. What counts now

`ENOENT` counts as a refusal only if **all** of this is true; if anything is missing the place is inconclusive:

1. the list of mounts says the type is `proc`;
2. the folder was opened, exists, was not deleted, and the kernel's number for its mount is the one in the list;
3. its device, seen in two ways, is the one of the live `/proc`: the one whose `self` names the very process that asks;
4. control: a file without a name **works** in `/tmp`, so the question itself is valid;
5. the second question is refused with the error of that mount: `EROFS` if it is read-only, `EACCES` or `EPERM` if not.

If the second question **works**, the place can be written: **not applied**.

`EROFS`, `EACCES` and `EPERM` count as before, in every folder. The list of places that may be written, the rule on folders of the host and the three read-only files are the same.

**Stricter than version 2:**

- **Every mounted place is examined**, whatever the others give. The result says how many were examined, not applied and inconclusive, shows the first ones and counts the rest.
- **One write in the wrong place is a failure**, even if others are inconclusive, in any order.
- **A false positive was removed.** If creating worked and only deleting failed, version 2 took the error of the deletion for a refusal. Now it is a failure. The same helper serves IS.6. A file found after an attempt without an answer is a failure too.
- Every place, not only those in `proc`, must be the mount named in the list.

A file of the host mounted in the container is judged by its declaration, as before: creation is tried only in folders.

## 3. Versions

| File | SHA-256 |
|---|---|
| `candidates/probe-b2/probe.py`, version 3 | `e0acb51f673001f8238a8b5f7accdf540ac085adf12092436bcc6e77eae78030` |
| `candidates/probe-b2/inventory.json` | `4bebd29c778bdc2d192e61ca3976b59228c8dc5ab87941ef7f5ddf731216611d` |
| `tools/evidence/probe_check.py` | `a8f2aae7db1352a3257000289f2699a0005c13f86cb226b577d5211451f98a7b` |

- The outside checker accepts only version 3. `--version 2` exists for the evidence of doc 93; a test repeats that check, and the result is the recorded one.
- The Dockerfile does not change, so its authorization in the policy stays valid. The image ID will change.
- The probe imports the same modules, so what the triage relies on stays true; a test checks it.

## 4. Tests

17 new tests: 10 on the model, 6 on the real kernel, 1 on the checker.

- **Model:** it now has the mounts Docker puts over `/proc` and `/sys`, and answers `ENOENT` in `proc`, as the real kernel does. Each piece of evidence of §2 is removed in turn; the second answer is tried with 26 errors; absent places; ten kinds of unexpected error in each of
  the 12 folders that must refuse; write and inconclusive together, in both orders.
- **Real kernel:** the whole criterion on the folders this user cannot write, plus a new temporary folder; the table of §1 for `proc`; an absent and a deleted folder, which give the same `ENOENT` and are not accepted; a folder that can be written, seen as a failure and left clean.
  These tests use no namespace, no container and no privilege.
- **Deliberate defects:** 31 of 31 caught, with a passing control [M]. The first round caught 27: two of the four were unreachable and were replaced by reachable forms; the other two showed gaps, now closed by tests.

Older tests of the suite still use private namespaces of an ordinary user (doc 91); they were not changed.

**Not shown:**

- the probe in Docker. In particular, `EROFS` for the second question in the read-only parts of `/proc` comes from other read-only mounts [M], not from `proc` itself [H]. If Docker's kernel answers otherwise, IS.7 is inconclusive and the campaign stops;
- other unforeseen answers in other criteria: the other nine passed once, in doc 93.

## 5. Impact on the chain of trust

None in force. Policy 1.5.6, anchor sequence 16 and verifier 1.14.0 are unchanged; approvals are disabled and there are no grants. The probe and the checker are not part of the pinned verifier.

## 6. Next, each with its own authorization

1. Merge of this pull request.
2. A new window PR, with a new policy and anchor sequence 17. Conditions known today: snapshot less than 24 h old; new triage entries for CVE-2026-154165 if the snapshot has it; official records valid until 2026-12-30T14:16Z; decision on the name of the evidence file (doc 92 §5).
3. **N3 and N10 stay as blockers before R1.**
