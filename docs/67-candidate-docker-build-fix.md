# 67. Attempt 1 of the probe and the Docker build fix

Status: **offline fix, awaiting the owner's review**. Authorized by the owner on 2026-12-23 (doc 05, "Docker build fix"),
from `main` `61aa517`. No merge, dispatch, rerun, pull, build or scan by the agent. Policy, anchor, grants, verifier
bundle, gates and workflows are unchanged.

## 1. Attempt 1 [M]

Run 51333499319, attempt 1, `probe-b2`, commit `61aa517`, dispatched once by `payer-readiness-bot` at 12:34:51Z.

| Item | Evidence |
|---|---|
| Approval 1 | `gcp-candidate-build`, `approved`, by `matheusjo83` (ID 139911423), comment `build probe-b2 run 51333499319 attempt 1` |
| `build` job | 12:37:34–12:37:47Z; the gate step took 6.6 s and ended with `refused: build_failed: pipeline: build failed` (exit 2) |
| `execute` job | skipped; `gcp-candidate` was never approved; no image was run |
| Artifacts | none; no record was made |

**V1 and V2 remain unvalidated.** The run ended before their checks. The build approval appears in the listing under
its own environment, which is one part of V1.4. The other part (it is not counted for `gcp-candidate`) was not
exercised, so V1.4 is not passed either.

## 2. Causes: what is proven and what is not

| Statement | Label |
|---|---|
| The `docker buildx build` command failed | **M** (the code `build_failed` has one origin) |
| SG2, the grants and the image pulls had passed | inferred from the code order; the log does not list them |
| The error text was discarded by our adapter, so the log cannot name the cause | **M** |
| Runner image `ubuntu-24.04` 20261129.29.1 (log) ships Docker 28.0.4 and buildx 0.39.1 (its published manifest) | **M** (documented) |
| Rule 1: buildx creates its state directory at start (`store.New`, `confutil.NewConfig`). The adapter set `HOME=/nonexistent` and no other directory, which the runner's user cannot create | **M** (source); that this stopped attempt 1 is **H**, very likely |
| Rule 2: with the `docker` driver, `type=docker` with `dest` is refused unless the worker has the containerd snapshotter (`build/opt.go`, `driver/docker/driver.go`). The runner's install script does not turn it on, and Docker 28 leaves it off by default | **M** (source); that it would have stopped the build after rule 1 is **H**, very likely |
| The corrected build works on the real runner | **H**, pending a new authorized run |

## 3. Fix (`build_pipeline.py`, outside the verifier bundle)

1. **Private buildx configuration.** Each buildx call gets a new empty directory (mode 0700), as `DOCKER_CONFIG` and
   `BUILDX_CONFIG`, removed afterwards even on failure. `HOME` stays `/nonexistent`. No host configuration is read, so
   no registry credential is available.
2. **Containerd image store, before the pulls.** Images pulled into the classic store are not visible in the other one.
   - If the daemon already reports it, nothing changes.
   - Otherwise it is turned on only when `GITHUB_ACTIONS=true` and `RUNNER_ENVIRONMENT=github-hosted`. The feature is
     added to `daemon.json`, keeping its other settings, and Docker is restarted through the runner's `sudo`.
   - The daemon must then report `io.containerd.snapshotter.v1`, and the default builder must be the `docker` driver
     with the snapshotter label that buildx itself checks.
   - Refusals: `containerd_store_unavailable`, `exporter_unsupported`. Both come before any pull or build.
3. **Error text.** Failures of build, load, pull, database import, scan and store activation now carry the end of
   stderr. It is sanitized with the repository's evidence sanitizer, plus known secrets of the environment, URL user
   information, URL queries and authorization values. It is one printable line of at most 1500 characters. If anything
   sensitive may remain, the text is withheld.

**No workflow change was needed:** the pipeline runs these steps inside the driver that both jobs already call.

## 4. Export format

Read from BuildKit v0.20.2, containerd v2.0.4 and moby v28.0.4, the versions of Docker 28.0.4:

- The archive has `index.json`, `manifest.json` and `blobs/`, with Docker media types and gzip layers. `index.json` names
  the manifest directly. `rewrite-timestamp` is an option of this exporter.
- After `docker load`, the image ID is the **manifest digest**, not the configuration digest.
- SG3, the identity resolver (`oci_identity`) and SG4 accept this shape without change: a fixture with it passes the
  whole pipeline and SG4 offline.
- A base already pulled by digest is found in the local store. If that lookup failed, BuildKit would ask the registry
  for the same authorized digest; it cannot obtain other content. V3.6 (no layer download in the build log) stays the
  observable check **[H]**.

## 5. Tests

`tests/test_candidate_docker_adapter.py`, 19 tests against a simulator of the rules in §2. Two regression tests show the
old environment failing by rule 1 and the old daemon state failing by rule 2. They prove the adapter against the
documented rules, not the cause of attempt 1 and not the real Docker.

Mutation check: 21 mutants. 20 were caught at first; one (inspection failure ignored) still refused but lost the cause,
and is caught after a stronger assertion.

## 6. Next steps (each needs the owner)

1. Review and merge. The window of doc 66 still applies: a merge is useful until about 20:00Z on 2026-12-23 [E].
2. A **new** dispatch of `probe-b2`. A rerun of 51333499319 would use the old commit.
