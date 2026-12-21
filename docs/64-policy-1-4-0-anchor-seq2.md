# 64. Policy 1.4.0 and anchor sequence 2 (PR A of the campaign)

Status: **declarative, inert**. Authorized by the owner on 2026-12-21 (doc 05, "PR A"), from `main` `d715a0c`.
The build and pull authorizations added here are **not** authorizations to run anything. Approvals stay disabled
and there is no tool grant, so nothing can be pulled, built, scanned or run from this policy. A test shows this:
the probe with the committed policy refuses with `tool_not_authorized` before any pull or build.

## 1. Policy 1.4.0 (digest `37a3632a87fdf09daa002dfa7ee8da59bd4e80ae180eb16c4739414ef1c81d14`)

Policy 1.3.0 (`f18f1eba…`) plus, and nothing else (a test removes the additions and recomputes the 1.3.0 digest):

| Addition | Value |
|---|---|
| `build_authorizations` | `pdr-candidate/probe-b2:1`, Dockerfile SHA-256 `02e2da8db74f8789a0fd3d691fd6e71158d91eff854e5476c8bbca4c01425c81` (held out, doc 63 §3), no review finding |
| `pull_authorizations` | `python:3.12-bookworm@sha256:d1f53c761efb83cc3c238a8ee02e85384c7482f2b282fcbc817e5a38e3d55cd7` (R1 build stage) and `python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016` (R1 and probe runtime), each with purpose `candidate-base` |
| `version`, `about` | 1.4.0; one sentence appended |

**No implicit download and no widening:**

- **Exactly the needed digests.** The pull list equals the set of external images of the authorized candidate
  Dockerfiles, compared by test. The R1 Dockerfile and the held-out probe Dockerfile have no other external image.
  Each entry is a full digest pin. Another digest of the same name is refused.
- **Purpose.** The images workflow (`tools/images/build_and_scan.py`) also calls `guard.require_pull`, and its
  `python-base` is the same reference as the runtime base. An entry without a purpose would have let that path pull
  it too. So each entry now names its purpose:
  - `candidate-base` is used only by `build_pipeline`;
  - `analyzed-image` is the images workflow's default.

  A `candidate-base` entry does not authorize an `analyzed-image` pull, and the reverse; a test checks both. The
  `images` check (`ci_images.py`) and the workflow do not read `pull_authorizations`.
- **A pull needs more than a policy entry.** It runs only inside `build_pipeline`, after SG2 and after the
  scanner's grants are present (none today). The build keeps `--pull=false`.
- **Code, not policy validation.** The purpose check is in `guard.py`, outside the verifier bundle: the verifier
  pin `cb00427f…` is unchanged.

## 2. Anchor sequence 2

`security/trust/gcp.json`:

- version `1.1.0`, sequence 2;
- `policy_pin` set to `37a3632a…`, valid until 2027-01-31;
- `superseded_policies` set to [`f18f1eba…`];
- identity, approver, environment, verifier pin and runner unchanged.

The tests replay the real history (sequence 1 as merged, then 2). A revert to sequence 1, or to the 1.3.0 pin,
refuses (`trust_rollback`). A future `superseded_policies` list must be sorted.

## 3. Campaign window, revised

| Step | Policy | Anchor |
|---|---|---|
| A (this) | 1.4.0: probe build authorization, candidate-base pulls | 2 |
| B | — (probe Dockerfile only; the `images` check judges it statically with 1.4.0) | — |
| C | 1.4.1: four scanner grants with one pinned database snapshot, approvals enabled | 3 |
| C′ (only if needed) | 1.4.x: new snapshot and grants | +1 each |
| D | 1.4.y: approvals disabled, grants removed | +1 |

**Grant expiry:**

- Each grant is valid for at most 24 h.
- The guard reads the clock at job start, so a job may run past `valid_until` by up to its 240-minute limit.
- **Rule:** the last job starts no later than `valid_until` − 4 h. Recommended `valid_until` is the snapshot's
  `built` + 24 h, so the grants never outlive the database age limit.

**Snapshot update:**

- `db_fetch` downloads the listing's *latest* archive, and SG1 refuses unless it is the pinned snapshot.
- A new database publication during the window therefore ends it (`db_mismatch`). Publication is about daily [H].
  The usable window is the shorter of:
  - the time until the next publication;
  - `built` + 24 h;
  - `valid_until` − 4 h for the last job start.
- **Recovery:** a C′ PR with a new snapshot, new grants and anchor +1. Each C′ costs an owner review, about 1 h [E].

**Estimate [E]:**

| Phase | Duration |
|---|---|
| PR C ready, CI and merge | about 1 h |
| Probe, 3 runs | 1.5–2 h |
| R1, one run | 3–8.5 h |
| **Total from PR C** | **5.5–11.5 h** |

This fits one snapshot only if PR C is written within about 3 h of `built` and the next publication does not come
first.

**Option, for an owner decision before PR C:** fetch the pinned snapshot's own archive instead of *latest*. The
listing's archive paths carry a timestamp [H]. The window would then depend only on `built` + 24 h and the grant
validity, not on the publication cadence. This is a code change in `build_pipeline.db_fetch` (outside the
verifier bundle) with its own tests. Without it, plan for one possible C′.

## 4. Not done

No grant, no approval enablement, no pull, build, scan or run, no workflow dispatch, no workflow or environment
change. The probe Dockerfile is still held out (PR B).
