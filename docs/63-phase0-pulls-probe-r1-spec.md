# 63. Phase 0: explicit pulls by digest, the B2 validation probe, the definitive R1 specification

Status: **offline**. Authorized by the owner on 2026-12-21 (doc 05, "Phase 0"), from `main` `f96e748`. No policy
change, no pull, build, scan or run, no workflow dispatch. The campaign sequence (§5) is approved as planning only.

## 1. Explicit pulls by digest (no implicit download in the build)

Before, the pipeline ran the scanner with `docker run --pull=never` without ever pulling it, and left the Dockerfile's
bases to be fetched implicitly by the build, under no authorization. Now (`build_pipeline.run`, after SG2):

1. **Scanner grants checked before any build**: `pull`, `db-update`, `artifact-read` and exactly one
   `tool-execution` grant with a pinned database snapshot. A missing grant refuses before hours of building.
   `tool-execution` is checked again with the downloaded snapshot, as before.
2. **External images** (`sg2_build.external_images`): every `FROM` base that is not an earlier stage, and every
   `COPY --from=` or `RUN --mount=...,from=` source that is not a stage name or index. Each must be pinned by digest
   and contain no build argument, or the run refuses (`stage_refused`); `scratch` fetches nothing.
3. **Bases**: each must be listed in the trusted policy's `pull_authorizations` (`guard.require_pull`), or the run
   refuses (`pull_not_authorized`) before any pull. The policy code now validates that list: unique entries
   `{reference, reason}`, each reference `name[:tag]@sha256:<64 hex>`. The active policy's list stays empty.
4. **Pull adapter** (`Tools.pull`): `docker pull --quiet --platform=<spec or tool platform> <reference>` with an
   environment that has no Docker configuration (anonymous: no registry credential can be used), then
   `docker image inspect` must report a repository digest equal to the pinned one (`pull_unverified` otherwise;
   `pull_failed` on a failed pull).
5. **Scanner image**: pulled the same way, under its `pull` grant, for the tool's pinned platform.
6. The build keeps `--pull=false` and `--network=none` for build steps; every image it uses is already present.
   The provenance record lists the pulled references (`pulled`).

[H] for the first run: with the default `docker` builder, `--pull=false` and every base present by digest, BuildKit
fetches nothing. The observable check (V3.6, §6) is that the build log shows no layer download.

## 2. Definitive R1 specification

`security/candidates/duckdb-d.json` (spec 1.1) replaces `candidates/duckdb-d/spec.draft.json`:

- its 24 acquisitions are the 24 entries of `candidates/duckdb-d/lock.json`, field for field (the lock's `role`
  excepted), each with `image_path: null` (a build input) and a `context_path` under `inputs/`. The draft had left
  out `published_by` on 16 entries; it is restored from the lock;
- its Dockerfile is the committed one, SHA-256 `a5fd73416f02a395cba955ee29cdce78374c81ddfa56f309b1ac1314685c68ba`,
  the build authorization of policy 1.3.0 for `pdr-candidate/duckdb-d:1.5.6`;
- external images: `python:3.12-bookworm@sha256:d1f53c76…` (build stage) and `python:3.12-slim@sha256:5b5fe805…`
  (runtime). Both need a `pull_authorizations` entry (§5, PR A).

The built path and the DuckLake snapshot numbering remain [H] until the first build (doc 58 §4, §6). `triage` is
`null`: any High in the runtime base refuses at SG1. The probe uses the same base and finds this in minutes.

## 3. B2 validation probe (`probe-b2`)

A minimal synthetic candidate for V1 and V2 (doc 57 §4), with no third-party payload and no acquisition:

| File | Role |
|---|---|
| `security/candidates/probe-b2.json` | spec 1.1: image `pdr-candidate/probe-b2:1`, built component `opt/probe/probe.py`, inventory from the image |
| `candidates/probe-b2/probe.py` | standard library only; prints a JSON report and exits 0 only if it runs as non-root, cannot write its own files and has no network route |
| `candidates/probe-b2/inventory.json` | the probe file and its SHA-256; no third-party component |
| `candidates/probe-b2/Dockerfile` | **held out** (below) |

**Same controls as R1, no privileged path.** The probe goes through the same steps:

- the same spec loader and pipeline;
- SG2, with a build authorization by Dockerfile SHA-256;
- the same pull authorizations and scanner grants;
- the same SG1, SG3, SG4 and SG5;
- the same anchor and approval comment.

No gate module and no policy entry names it (a test checks this). Its runtime base is R1's.

**Dockerfile held out.** A new candidate Dockerfile without a trusted build authorization makes the `images` check
refuse (`build_not_authorized`, doc 61). As with R1 (doc 58 §7), it is recorded here and committed in its own PR
after the policy authorizes it:

| Property | Value |
|---|---|
| Path | `candidates/probe-b2/Dockerfile` |
| SHA-256 | `02e2da8db74f8789a0fd3d691fd6e71158d91eff854e5476c8bbca4c01425c81` (390 bytes) |
| git blob | `0303c42cce39e0bc4328afdebbfc0747d21e3985` |
| Static SG2 | 0 block, 0 review |
| External images | `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` |

```dockerfile
# Probe B2 (doc 63): minimal synthetic candidate for the V1/V2 validation. Built only by
# tools/security/gate/build_pipeline.py, like any candidate: base pulled by digest beforehand, no build step.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
COPY probe.py inventory.json /opt/probe/
USER 10001
CMD ["python3", "-I", "/opt/probe/probe.py"]
```

## 4. Workflow v2 compatibility

No workflow change. Pulls run inside the driver (`candidate_run build` and `run`), which both jobs already call.
Each job has network access for the pulls, the database download and the advisory query, and no credential.
`check_workflows` passes unchanged. [H]: anonymous Docker Hub pulls from hosted runners are subject to rate
limits. The probe pulls 2 images per job, and R1 pulls 3 per job.

## 5. Campaign sequence (planning only; each step needs its own authorization)

The anchor pins the policy digest, so **every** policy PR moves the anchor to the next sequence.

| PR | Content | Anchor |
|---|---|---|
| A | policy 1.4.0: build authorization of the probe Dockerfile `02e2da8d…`; `pull_authorizations` for the two bases; approvals still disabled, no grants | sequence 2 (supersedes `f18f1eba…`) |
| B | the probe Dockerfile only (the `images` check judges it statically) | — |
| C | policy 1.4.1, written immediately before the window: the four scanner grants (`pull`, `db-update`, `artifact-read`, `tool-execution` pinned to the chosen database snapshot), approvals enabled | sequence 3 |
| runs | probe (V1, V2), then R1 (V3, equivalence) | — |
| D | policy 1.4.2: approvals disabled, grants removed | sequence 4 |

## 6. Window, revised

**Constraints [M, from the code and policy 1.3.0]:**

- **Grant validity:** at most 24 h. The guard checks it with the clock at job start, so a job that starts before
  expiry may run on for up to its 240-minute limit. Rule: start the last job no later than `valid_until` − 4 h.
- **Database snapshot age:** the `built` time plus 24 h must not be past at execution (SG4).
- **Same snapshot:** the pipeline downloads the listing's **latest** archive. It must equal the pinned SHA-256, or
  the run refuses with `db_mismatch`. So every scan of the campaign must happen before the database publishes its
  next snapshot (about daily [H]).
- **Record validity:** 3 h after each job's pipeline time. Each job makes its own record.

**Durations [E]:**

| Step | Probe | R1 |
|---|---|---|
| Build job | 10–20 min | 1.5–3 h (limit 4 h) |
| Execute job | 10–20 min | 1.5–3 h (limit 4 h) |
| Owner approvals (two per run) | about 10 min | about 10 min |
| Planned runs | 3 (V1.5 negative; V1 and V2 with a re-run; a new run for V2.4) | 1, plus at most 1 retry |

**Totals [E]:**

- **Probe:** about 1.5–2 h.
- **R1:** 3–6.5 h per run, up to 8.5 h at the job limits.
- **From the snapshot's `built` time:** PR C preparation, CI and owner review take about 1 h. The probe adds about
  2 h and one R1 run adds up to 8.5 h, so the campaign ends 11–12 h after `built`. One R1 retry brings it to about
  20 h.

**Rule:** pick a snapshot whose `built` is under 3 h old when PR C is written. Dispatch the probe within 1 h of the
merge. Allow at most one R1 retry per window. Anything more is a new window: a new snapshot, PR C' and anchor
sequence +1. A new database snapshot published during the window ends it (`db_mismatch`) [H].

**Interruption:** any refusal code not planned by V1–V3; a job timeout; disk exhaustion on the runner [H]; a build
that is not reproducible (then B1 is presented first); a pull rate limit. No retry without analysis.

**Cost [E]:** USD 0.00 in GCP (no cloud call in the workflow). Standard hosted runners for a public repository are
not billed [E].

## 7. Evidence expected

- **Security:**
  - each job's record (`pdr.signed-authorization/1.3`);
  - SG0–SG5 results;
  - the conventional and compiled scans with the pinned snapshot;
  - the supplementary OSV record for CRoaring with its positive control;
  - the approvals listing (V1);
  - the pulled references and digests;
  - image IDs and artifact digests in both jobs (V3);
  - build logs without layer downloads (V3.6).
- **Functional:**
  - the probe's JSON report;
  - R1's `selfcheck.py`: version, linked extensions, DuckLake cycle.
  - The A-23 rows need a separate authorization (doc 58 §4).

## 8. Not done

No policy change, no approval enablement, no grant, no pull, build or scan, no workflow dispatch, no workflow change.
