# 81. R1 preparation: problems found, base image, and plan

Status: **draft PR, documentation only**. Authorized by the owner on 2026-12-23 (doc 05, "R1 preparation"), from `main` `3de9c7d`.
Nothing here is implemented. Policy 1.5.4, anchor sequence 11, verifier 1.11.0 and the absence of grants are unchanged. No image, package
or source code was downloaded; the facts come from this repository and from public metadata read on 2026-12-23. **R1 stays blocked.**

Labels: [M] read or measured; [E] estimate; [H] hypothesis, to be shown by a real build. **DuckDB has never been built or scanned here, so
all evidence in this document is offline.**

**Update 2026-12-23:** merged as `5a5dbf9` (PR #63). The owner approved D1, D2 and D3 with conditions and authorized D4 (doc 05). The result of D4, three more
problems of the recipe and the proposal D5 are in [doc 82](82-r1-static-inventory.md), which also replaces the origin of the OpenSSL port in §4.

## 1. Summary

- The current recipe would not produce an accepted image. Eight problems were known; this review solved one on paper and found two more.
- The runtime base must change. Recommendation: Red Hat UBI 10 with Python 3.12 (§3), subject to a real scan.
- OpenSSL must change from 3.6.5 to the 3.5 long-term series: 3.6 is out of support, and a clean scan of it would mislead (§4).
- The build should fit the time limit. Disk is the tighter resource (§7).
- Before R1, one run of the probe validates GATE-PIN and V2.5 (§9).

## 2. The problems and the proposed solutions

| # | Problem | Evidence | Proposed solution | Where |
|---|---|---|---|---|
| 1 | `postgres_scanner` needs the submodule `database-connector`; GitHub archives leave submodules out | [M] the tree at `318dabb2` points to `duckdb/database-connector` at `0a8505f775dae7bb30edd37f848d5975bf72884e` (MIT); the lock has no such entry | a 25th lock entry, the archive of exactly that commit, unpacked in its place | recipe |
| 2 | The official build applies patches to `httpfs` | [M] at DuckDB `069cc9f9` there is one patch, `skip-glob-s3-recursive-test.patch` (382 bytes), added by the commit "Skip glob_s3_recursive HTTPFS test"; none for the other two extensions | **no patch needed**: by its name and commit it only skips a test. Record the exclusion; the source stays unpatched, as ADR 0018 §1 requires | closed on paper |
| 3 | The official build does not link `postgres_scanner` statically (`DONT_LINK`) | [M] official extension list | keep the static link (ADR 0018). The first build shows whether it works [H]. If it fails, stop and return to the owner; unsigned loadable extensions stay forbidden | recipe |
| 4 | `builtin-baseline` and the version override are read through Git; the vcpkg archive has no `.git` | [M] recipe; [M] [vcpkg documentation](https://learn.microsoft.com/en-us/vcpkg/concepts/manifest-mode): without a baseline, the ports in the tree are used | remove the baseline and the override, as in the official extension manifests; take **every** port from the verified trees as overlays, so that no version depends on Git. If the tool still demands a baseline [H], use a local filesystem registry | recipe |
| 5 | PostgreSQL 18 needs Flex and Bison to build | [M] [PostgreSQL requirements](https://www.postgresql.org/docs/18/install-requirements.html); neither is in the package list of the current `python:3.12-bookworm`, nor is `zip` | add the missing Debian packages as locked inputs (exact version and hash), installed without network. SG0 needs a new artifact type for them | policy, recipe |
| 6 | The build is cut after 2 h | [M] `Tools.build`, 7,200 s; the 1.5 to 3 h of doc 63 was an estimate | no change for now: the official build of the same version took 24 min (§7). Raise it only if a real build passes 90 min | — |
| 7 | `selfcheck.py` writes temporary files, and the container has no writable place | [M] `CONTAINER_FLAGS`; a simulation of the same condition fails | a small memory-only `/tmp` (§5) | verifier |
| 8 | The inventory leaves out the libraries inside DuckDB | [M] 30 folders in `third_party` at `069cc9f9`; none is in `gen_inventory.py` | complete inventory, checked against what the build really used (§6) | verifier, recipe |
| 9 | **New.** OpenSSL 3.6 is out of support | §4 | OpenSSL 3.5 LTS, 3.5.10 or later | recipe |
| 10 | **New.** When SG1 refuses, it reports how many findings, not which | [M] `high_not_evaluated: N unique`; a refused build publishes no record | print the public identifiers and packages, sorted and limited in size. The decision does not change. Without it, a refused run cannot be triaged | verifier |

## 3. Runtime base with Python 3.12

What R1 needs [M/H]: Python 3.12 (the wheel is built for it), glibc at least as new as the builder's (2.36 today), and `libstdc++`. Each base
was compared with the CVEs that blocked the current one (doc 69).

| Base (amd64) | Security fixes | Compatibility | Availability | Verdict |
|---|---|---|---|---|
| Current pin, `python:3.12-slim@sha256:5b5fe805…` | 11 High with a fix not applied; two Perl ones (9.8 and 9.1) without a fix | yes | still served [M] | **blocked** |
| New `python:3.12-slim` (Debian 13, `c0f2c86b…`, 2026-12-19) | the fixes exist in Debian; **the two Perl ones are still open** [M] | yes | public, by digest | blocked |
| `python:3.12-slim-bookworm` (Debian 12, `139b4d7d…`) | the same Perl ones are open; part of the OpenSSL and glibc ones too [M] | yes | public, by digest | blocked |
| `ubuntu/python:3.12-24.04` (`1a477568…`, 2026-12-21) | Perl and OpenSSL fixed; two glibc ones and at least one SQLite one still open [M] | glibc 2.39; no shell or `pip`; `libstdc++` not confirmed [H] | public; supported until 05/2029 | **second choice** |
| **`ubi10/python-312-minimal`** (`cf90d203…`, 2026-12-23) | details below | glibc 2.39, `libstdc++` 14, Python 3.12.16 [M] | public without login; the digest answers [M]; rebuilt three times in the last week | **recommended** |
| `ubi9/python-312-minimal` | not assessed further | glibc 2.34, older than the builder's | public | no |
| Chainguard Python | — | the free tier offers only the latest Python, not 3.12 (doc 72) | — | no |
| Alpine | — | another C library (musl) | public | no |

**UBI 10, from the supplier's catalog [M]:** 114 packages; **no Perl**; grade A; no known unapplied fix listed on 2026-12-23 (as a control, the
build of 2026-05-26 lists 303). The installed
packages are at or after the version with the fix for the glibc, SQLite, util-linux, libacl, ncurses and OpenSSL findings of doc 69 that
Red Hat publishes.

**What is not shown yet:**

- Red Hat has no record of CVE-2026-146837 (glibc) and CVE-2026-120664 (OpenSSL). The second affects 3.5.10 by OpenSSL's own page, so it is
  likely to appear and need triage.
- The catalog lists missing fixes; it may not list flaws that have no fix yet. Only the scan decides.
- The scanner has never read a Red Hat image here. **Positive control required:** the scan must recognize the 114 packages. An image whose
  packages are not recognized would look clean. The same holds, more strongly, for the Ubuntu image, which has no usual package database [H].

**Consequences for the recipe:** no `useradd` (use the numeric user), an explicit entry point (the supplier's start script must not run), and
another folder for the module. The digest is chosen again just before the policy PR, since the image changes every few days. The gate's
Dockerfile parser accepts this registry [M]; the policy must authorize the pull.

**Builder.** It never reaches the final image, but its compiler does shape the module.

| Builder | For | Against |
|---|---|---|
| **`python:3.12-bookworm`, new digest (recommended)** | same family as today; compilers included; glibc 2.36 fits UBI 10 | three tools to add (problem 5); not the official builder |
| manylinux 2.28 | the published wheel is tagged for it [M], so closest to the official build | another registry and image to assess; Flex and Bison not confirmed |

## 4. OpenSSL: a clean scan that would mislead

- On 2026-12-01 OpenSSL released 4.1.1, 4.0.4 and 3.5.10. There is no 3.6.6 [M].
- The [release strategy](https://openssl-library.org/policies/releasestrat/index.html) lists 4.1, 4.0 and 3.5 as supported, not 3.6 [M]. vcpkg
  returned to 3.5 on 2026-12-02 with the message "Switch back from EOL 3.6 to LTS 3.5 series" [M].
- The [new advisories](https://openssl-library.org/news/vulnerabilities/index.html) no longer say anything about 3.6. The nine High findings fixed
  in 3.5.10 affect 3.5 **and** 4.0, so 3.6, between them, is probably affected too [H].

So a scan of 3.6.5 may find nothing because nobody evaluates it any more. **Proposal:** OpenSSL **3.5.10**, or 3.5.11 if already released
(it fixes CVE-2026-120664), supported until 2030-04-08. The port comes from vcpkg `d7174ea7ca`, or from a later release that has it. Doc 51 §9
had noted this line and not proposed it; the end of support changes that conclusion. The versions are not fixed by ADR 0018 (§2), but the
change is an owner decision.

**The other versions [M]:** curl lists no advisory for 8.24.0, its latest; 18.7 is the latest PostgreSQL 18 on the security page. By NVD version
ranges there is nothing for curl 8.24.0, libpq 18.7, zlib 1.3.2 or lz4 1.10.0. That is not a scan; doc 51 §9 had one High reported
by the scanner for zlib 1.3.2, which may come back (zlib 1.4 exists since 2026-11-05). **General rule proposed:** the inventory
records, for each component, whether its series is still supported; an unsupported one is refused or taken to the owner.

## 5. Temporary area for the self-check

Add to the container's options one memory-only folder:

`--tmpfs=/tmp:rw,noexec,nosuid,nodev,size=64m,mode=0700,uid=10001,gid=10001`

- **The image's file system stays read-only.** The folder is in memory, limited to 64 MB, visible only to the container's user, disappears at the
  end, and nothing can be executed from it. It counts in the existing 4 GB limit.
- DuckDB is linked statically, so it loads nothing from there.
- **Rejected:** a writable image, a folder of the runner, running as root, or using `/dev/shm`, which Docker may leave writable without our
  having declared it [H].
- **Tests required:** exact option; a program in `/tmp` does not run; writing anywhere else fails; more than 64 MB fails; the probe still passes.
- It changes `candidate_run.py`, a pinned file: new verifier version and anchor sequence.

## 6. Complete inventory

At DuckDB `069cc9f9`, `third_party` has 30 folders [M]:

brotli, catch, concurrentqueue, fast_float, fastpforlib, fmt, fsst, httplib, hyperloglog, imdb, jaro_winkler, jemalloc, libpg_query, lz4, mbedtls,
miniz, parquet, pcg, pdqsort, re2, ska_sort, skiplist, snappy, snowball, tdigest, thrift, utf8proc, vergesort, yyjson, zstd.

Which are really in the module, and in which versions, is **not known yet**: it needs the source, which was not read. DuckDB has changed some of
them, so the version alone does not describe them.

**Proposal:**

1. **Facts, not a hand-made list.** The build records which files were compiled or included. From that comes the list of folders used.
2. **Reviewed table in the repository**, one line per library: name, version, the file that proves it, identifier for the scanner, and whether
   DuckDB changed it. Copies with the same name as a vcpkg library (lz4, zstd, brotli) are separate lines.
3. **Refusal** if the build used a folder that is not in the table, or if the table has one that was not used.
4. Also listed: pybind11 (its headers are compiled in), `database-connector` and the three extensions.

| Class | Treatment |
|---|---|
| Has an identifier in the vulnerability database | normal scan |
| No identifier, known repository and commit | the supplementary query of contract 1.3, with its positive control |
| Neither, or no possible control | **blocks**, and goes to the owner one by one. `relevant: false` is never used to pass |

**Main risk:** the third class may be large, because many are small header libraries [H]. It is better to know the list before opening a window. For
that, the source archive must be read, which needs authorization (§11).

## 7. Time, disk and memory

| Resource | Available | Expected | Assessment |
|---|---|---|---|
| Time | 2 h for the build, 4 h for the job [M] | the official 1.5.6 wheel for Python 3.12 took **24 min** on `ubuntu-24.04`, and an earlier job named "Seed", which probably prepares its cache [H], 23 min [M]. R1 has no cache, and adds OpenSSL, curl, libpq and three extensions: **45 to 100 min** [E] | fits; confirm |
| Memory | 16 GB, 4 processors ([GitHub](https://docs.github.com/en/actions/reference/runners/github-hosted-runners)) | the same size of machine builds the official wheel | fits [H] |
| Disk | 14 GB [M, documented] | 7 to 10 GB [E]: images, sources, vcpkg, objects, two copies of the image | **tightest**; measure at the start and the end of the build |
| Execution | 4 GB, network none [M] | small tables, at most 64 MB temporary | fits |

- The 25 GB in [DuckDB's documentation](https://duckdb.org/docs/current/dev/building/overview) is for debug builds; R1 is a release build.
- If the disk is not enough: delete each source folder after use, inside the build. Deleting the runner's tools is not proposed.
- vcpkg writes its errors to files, and the public log keeps only the last 1,500 characters. The recipe should print the end of the failed log.

## 8. V3: original kept, new criterion for the future

**V3.1 is not changed and is not declared passed.** It asks for two builds in the `build` job. Since doc 58 (b), each B2 job builds once, so V3.1
**cannot be assessed** in this architecture. V3.2 already compares two jobs. Dropping V3.1 without a substitute would leave two builds instead of
three.

| # | Check | Pass only if |
|---|---|---|
| **V3.7** (pending; future runs only) | Three independent builds of the same commit, each in its own job and on a new runner: the `build` job, the `execute` job, and `execute` again in an authorized re-run | (a) the three have equal image ID, manifest, configuration, layers and artifact digest; (b) equal hash of the DuckDB module and of the inventory; (c) no build cache shared or reused; (d) the runner image version of each is recorded; (e) any difference refuses, and no difference is "explained away" |

- **Not weaker than V3.1:** the number of builds stays three, and each comparison crosses machines. Builds on different machines also reveal what
  depends on the machine, which two builds on one runner do not.
- **Limit:** the three machines may have the same system version. If (d) shows that, it is stated in the result.
- V3.6 was already used (doc 63 §6), hence V3.7. V3.2 to V3.6 are unchanged. V3.7 is the first criterion to assess after the first accepted build.
- **Known risks to reproducibility [H]:** file order in static libraries, dates in generated files, paths in debug data, and Python's compiled files.
  If the builds differ, the campaign stops and the cause is studied; the criterion is not relaxed.

## 9. GATE-PIN and V2.5 before R1

One run of `probe-b2`, whose purpose is the operational validation of GATE-PIN. V2.5 uses the re-run of the same run, as doc 79 §2 requires. The
re-run is authorized here for GATE-PIN too: it shows the pin check again in a new attempt.

| Step | Owner's action | Evidence |
|---|---|---|
| 1. `build`, attempt 1 | approval 1 | GP.1, GP.2 |
| 2. `execute`, attempt 1 | approval 2, correct comment | GP.1 to GP.4; raw listing saved before the re-run |
| 3. `execute`, attempt 2 | approval 3, **comment of attempt 1** | must refuse, `approval_not_bound`; listing saved before and after |
| 4. `execute`, attempt 3 | approval 4, correct comment | must run; listing saved before and after; V2.5 decided |

| # | GATE-PIN check | Pass only if |
|---|---|---|
| GP.1 | Order | in every job, the pin step ends with success before any pull, download or build |
| GP.2 | Identity | the hash shown equals the anchor's, and the run's commit is the reviewed one |
| GP.3 | SG4 | repeats the check on the runner and passes |
| GP.4 | Cleanup | runs, and only after the pin step succeeded |

- This shows the **normal path** on GitHub. The **refusals** of an altered file stay offline evidence (33 defects, doc 80): showing them on GitHub
  would need an altered gate in `main`, which is not proposed.
- V2.5 must say whether earlier approvals were listed or omitted. **V2.3 stays not passed.**
- The official records of the probe's findings were collected on 2026-12-23 at about 14:16Z and are valid for 7 days. A run after 2026-12-30 needs new
  ones; this belongs in the PR of the window.
- Each step has its own authorization. Any unexpected result stops the campaign, without automatic retry.

## 10. Order of the next pull requests

| Order | Content | Depends on | Changes the anchor |
|---|---|---|---|
| 1 | this document | — | no |
| 2 | **Gate and policy, together:** temporary area, inventory rule, list of findings on refusal; new type for Debian packages; pull of the new bases; build authorization of the new Dockerfile. No grant | decisions of §11; the inventory list; the final Dockerfile | **yes**, 12 |
| 3 | **Recipe:** Dockerfile, lock with the new entries, build, inventory table, self-check | 2 merged, because the `images` check needs the Dockerfile already authorized | no |
| 4 | **Window 1:** new database snapshot and grants, approvals enabled | 3 | yes, 13 |
| — | probe run (§9), then a **diagnostic build of R1**: only the `build` job; its `execute` is not approved | 4 | — |
| 5 | **Triage of R1**, from the real list of findings | the diagnostic build | no |
| — | R1 run with V3.2 to V3.7 | 5, and a window still valid | — |
| 6 | **Closing:** grants removed, approvals disabled, results | the end of the runs | yes |

**Why this saves work:**

- Items 7, 8 and 10 of §2 change pinned files. Together they need one anchor change, not three.
- A failure in `build.sh` needs only a recipe PR: the policy authorizes the Dockerfile's hash, which stays the same. (That also means `build.sh` is
  protected by the commit and the review, not by the policy.)
- The diagnostic build gives the real list of findings before any execution is approved.
- **No local build is proposed.** It would run third-party code outside the gate.
- A window lasts at most 24 h. If the triage does not fit in it, the window is closed and another opened: two more PRs.

| Estimate until R1 is complete [E] | Minimum | Likely |
|---|---|---|
| PRs, this one included | 6 | 8 to 10 |
| Runs: probe, R1 diagnostic, R1 final | 3 | 4 to 5 |
| Environment approvals: 4 + 1 + 3 | 8 | 9 to 11 |
| Cost in GCP | USD 0.00 | USD 0.00 |

These replace the figures given to the owner in the chat earlier that day (5 PRs, 2 runs, 5 approvals at least), which did not count the diagnostic
build, the steps of V2.5 or the third build.

## 11. Decisions needed from the owner

| # | Decision | Recommendation |
|---|---|---|
| D1 | Runtime base | UBI 10 with Python 3.12; the Ubuntu image as second choice |
| D2 | OpenSSL series | 3.5 LTS instead of 3.6 |
| D3 | V3.7 | adopt for future runs; V3.1 kept as not assessable |
| D4 | Read the source archives already in the lock, plus `database-connector`, as data, without running anything, to list and identify the embedded libraries | authorize before PR 2 |
| D5 | Treatment of libraries without any identifier | decide after D4, one by one |

**The campaign stops if:** a Critical or known exploited finding appears; the builds differ; time or disk runs out; the scanner does not recognize the
base's packages; the static link of `postgres_scanner` fails; or anything unplanned happens.

## 12. Size of the inputs: 341 MB, not 260 MB

- The 24 sizes in `lock.json` add up to **341,368,527 bytes: 341 MB, or 326 MiB** [M]. SG0 checks each size, so the lock is the reference.
- Doc 58 §6 said "about 260 MB". It is an error of the text, not a change of the files: the lock has a single version in the history. The unit does not
  explain it either.
- The origin was not recorded. Without the OpenSSL and PostgreSQL archives the sum is 263 MB, so they may have been left out; that is only a
  hypothesis.
- Doc 58 now has a correction note. The effect is small: about 80 MB more per job, far below the limits. `database-connector`, the Debian packages and
  OpenSSL 3.5 will change the total again.

## 13. Limits of this review

- Metadata only: names, sizes, versions, dates and hashes. The content of the patch, of the ports and of the submodule was not read.
- The package list used in problem 5 is that of the current `python:3.12-bookworm`, not of the pinned digest.
- The status of the CVEs is of 2026-12-23. Four of the Ubuntu queries did not answer (one for SQLite, three for util-linux), and
  those entries were left out of the comparison.
- The correction of problem 2 replaces what was said in the chat earlier that day (possible failure or functional difference).
