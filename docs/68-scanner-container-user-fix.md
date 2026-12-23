# 68. Second probe run, scanner container fix and review of the remaining flow

Status: **offline fix, awaiting the owner's review**. Authorized by the owner on 2026-12-23 (doc 05, "Scanner container
fix"), from `main` `c3976b0`. No merge, dispatch, rerun, pull, build or scan by the agent. Policy, anchor, grants,
verifier bundle, gates and workflows are unchanged.

## 1. The second run

Run 51337340974, attempt 1, `probe-b2`, commit `c3976b0` (a new run, not a rerun of 51333499319).

| Item | Evidence | Label |
|---|---|---|
| Approval 1 | `gcp-candidate-build`, by `matheusjo83` (ID 139911423), comment `build probe-b2 run 51337340974 attempt 1` | M |
| `build` job | 13:02:51–13:03:10Z; `db_unavailable`: `unable to create db import temp dir: mkdir /db/tmp-v6-import…: permission denied` | M |
| `execute` job, artifacts | skipped; none; no image was run | M |
| Containerd store, pulls, build, load, SG3, database download and its SHA-256 | passed: the code reaches the import only after them; the log does not list them | inferred |
| Cause: a container root without capabilities cannot write a directory of the runner's user | the message (M) and the code; the directory's owner and mode were not logged | inferred |

**V1 and V2 remain unvalidated.** Doc 67's hypothesis that the corrected build works on the real runner is now supported
by the same inference.

## 2. Fix (`build_pipeline.py`, outside the verifier bundle)

1. **User.** Import and both scans run with `--user=<uid>:<gid>` of the pipeline's own process, never root
   (`scanner_user_privileged`). `--cap-drop=ALL`, `no-new-privileges`, the read-only root and `--network=none` stay.
2. **`/tmp`.** A tmpfs of that user, mode 0700, `noexec,nosuid,nodev`. No world-writable mode is used.
3. **Mounted directories.** `scan`, `db` and `dbarchive` are created with mode 0700. Before each container they must be
   real directories of this user with exactly that mode (`scanner_workspace_invalid`). Only the import can write the
   database; the input is always read-only.
4. **Refusal text.** A stage refusal now carries its counts (for example `high_not_evaluated: 28 unique`), sanitized and
   bounded as in doc 67.

## 3. Review of the remaining flow

Read from Grype v0.122.1, Stereoscope v0.4.2, moby v28.0.4 and runc v1.2.5 (documented; not run).

| Point | Finding | Result |
|---|---|---|
| Database directory | Grype extracts into a 0700 temporary directory and renames it: a scan under another user could not read it | **would have failed** with the user set only in the import; fixed (2.1) |
| `/tmp` | the runtime gives a tmpfs the mode of the image's directory and owner root, so an unprivileged user could not write the index files or the layer cache | **would have failed** with the user alone; fixed (2.2) |
| Scans on `/db:ro` | the database is opened `mode=ro&immutable=1`; no rebuild when importer and scanner are the same version | compatible |
| HOME, cache | no configuration file is needed; `HOME=/tmp`, `GRYPE_DB_CACHE_DIR=/db` | set explicitly |
| Network | the application update check is on by default. Without network it only logs an error | turned off |
| Archive input | `docker-archive:` reads the archive's `manifest.json` with gzip layers | compatible |
| Compiled SBOM | the probe's has no component; Grype returns an empty list, not `null` | compatible **[H]** |
| Output | `built` in the form the pipeline compares, `from` = `manual import`, scores as floats | accepted by SG1, the record and SG4 (tested) |
| Collection and publication | same user for all files, so cleanup can remove them; `review/` is written only on success | no change; see §5 |
| Memory and time | the index build may use about 1 GiB of cache, and `/tmp` is memory | **[H]** |

## 4. Blocker found: the probe cannot pass SG1

This is not a permission problem and this change does not solve it.

- SG1 refuses every High without a triage entry. The probe's specification has `triage: null`.
- The probe's base, `python:3.12-slim@sha256:5b5fe805…`, had **89 High findings (28 unique IDs)**, 31 of them with a fix,
  0 Critical and 0 known exploited, in the scan of `docs/evidence/v0.3.0` (database of 2026-12-11) **[M]**.
- None of the 89 is in the repository's triage file **[M]**.
- The count with the pinned snapshot of 2026-12-23 is unknown. That it is above zero is **[H]**, very likely, because the
  image is the same.

So a new run would most likely stop at `SG1 refused: high_not_evaluated`, before any approval of `gcp-candidate`. Doc 63 §2
had foreseen the refusal. R1 uses the same base.

| Option | Effect | Needs |
|---|---|---|
| **A. Triage of the probe's Highs (recommended)** | a committed file with a real assessment per finding, named by the specification. The gate stays as it is | owner authorization and review of each group; no policy or anchor change |
| B. Another base with fewer Highs | less to assess; probably not zero | new Dockerfile, policy version and anchor sequence |
| C. Run without triage | validates import and scans on the real runner, and returns the current count; V1/V2 cannot be reached | one more dispatch and approval |

## 5. Limit left as is

When SG1 refuses, the scan results are deleted with the work files, and only the counts reach the log. Publishing the
list of findings on refusal would help option A. It is a separate change to `candidate_run.py`, not made here.

## 6. Tests

`tests/test_candidate_scanner_run.py`, 10 tests. A simulator does the scanner's file operations on **real directories** and
decides access from their real owner and mode. That rule is checked against the host kernel. They cover the second run's
message, the two failures of §3, least privilege of every container, and the whole pipeline up to SG4 with a document in
the real output's shape. They do not prove the real container. Mutation check: 19 of 19 caught.

## 7. Next steps (each needs the owner)

1. Review and merge of this fix.
2. A decision on §4, before any new dispatch.
