# 57. R0: generic candidate build pipeline, and objective criteria for validating B2

Status: **offline implementation** (gate 1.7.0). Nothing was built, scanned, fetched, installed or run; no
environment, policy grant or anchor was created. Authorized by the owner on 2026-12-16 (R0 offline, separate PR,
after the B2 merge). ADR 0019 is approved by the owner **conditionally** on the operational validation of §4.

## 1. What R0 adds

`tools/security/gate/build_pipeline.py`, called by `candidate_run` for a candidate with a committed specification
`security/candidates/<id>.json` (`pdr.candidate-spec/1.0`). No specification is committed here; each family (R1
DuckDB, R2 Synthea, R3 HAPI) adds its own in its own brief. It reuses SG0-SG3, the guard and the record contract
unchanged and adds only orchestration:

| Step | Reused | Refusal code when it fails |
|---|---|---|
| Specification, Dockerfile, inventory and triage read from the git objects of the run's commit | git blob reader (mode 100644, bounded) | `pipeline_not_configured`, `spec_invalid`, `source_unreadable` |
| Each acquisition fetched download-only over HTTPS (no redirect away from HTTPS, size bound), then SG0 with the lock from the trusted commit | `sg0_acquire.check` | `origin_not_authorized`, `artifact_too_large`, `stage_refused` |
| SG2 before any build: the trusted policy must authorize the image name and exact Dockerfile SHA-256 | `guard.require_build` | `stage_refused` |
| Two builds, each from a fresh `git archive` of the context plus the verified acquisitions (which may not overwrite a committed file) | — | `spec_invalid`, `build_failed` |
| Both archives read by SG3's reader; config digest, manifest digest and layer digests must be equal | `sg3_image.read_image` | `build_not_reproducible`, `archive_invalid` |
| Load; SG3 with the reported image ID and the SG0 components as expected binaries | `sg3_image.check` | `load_failed`, `stage_refused` |
| Scanner: the policy's pinned tool image; grants for `db-update`, `artifact-read`, `tool-execution`; the database archive must have the SHA-256 the grant pins; import and scans without network; the scans must report the pinned snapshot's build time | `guard.require_tool_image` | `tool_not_authorized`, `db_unavailable`, `db_mismatch`, `scan_failed` |
| SG1 on the conventional scan (target: the image config) and the compiled scan (target: the inventory CycloneDX) | `sg1_inspect.check` | `stage_refused` |
| Record `pdr.signed-authorization/1.2`, kind `execution`, binding the artifact, all stage results and evidence; principal from the anchor's modality | `authorization.candidate` | `record_invalid`, `principal_ambiguous` |

**Deterministic build arguments** (identical for every build of one specification): `docker buildx build
--no-cache --pull=false --network=none --provenance=false --sbom=false --platform=<os/arch>
--build-arg=SOURCE_DATE_EPOCH=<spec> --tag=<spec image> --output=type=docker,dest=<archive>,rewrite-timestamp=true`,
with `SOURCE_DATE_EPOCH` also in the builder's environment and a minimal `PATH`. Base images must be pinned by
digest (SG2 blocks a tag). The context is the committed tree only (no untracked or locally modified file).

**Correction found by R0.** A real SG1 result contained a float (`scanner_coverage.ratio`), which SG4's strict JSON
refuses as a stage record: no real SG1 record could ever have been bound. It is now an integer,
`ratio_basis_points`. Earlier published evidence is not rewritten.

**Owner decisions each family needs before a real run** (none taken here): the specification; a
`build_authorizations` entry (image, Dockerfile SHA-256, reviewed findings); the artifact type's origins and minimum
authenticity; the three scanner grants (at most 24 h, the `tool-execution` grant pinning the database snapshot);
the anchor pinning that policy; approvals enabled.

## 2. Reuse across clouds

The module has no provider name, credential or endpoint. AWS and Azure implementations use the same module,
specification format and driver with their own specifications, anchors and environment names; only the
`security/candidates/` content is per implementation. The effort is recorded as reusable in the effort log.

## 3. B2 and R0 together

Job `build` runs the pipeline and outputs the image ID and the artifact digest. Job `execute` runs the same
pipeline again on another runner (two more builds) and refuses unless the image ID and artifact digest are equal
(`rebuild_divergent`), before reading any approval. A B2 run therefore makes four builds of one commit.

## 4. Objective criteria for the first real validation (each needs its own authorization)

Each criterion has one observable pass condition; anything else, or an inconclusive result, counts as a failure
(fail closed). The validation candidate should be synthetic and minimal (no third-party payload), so a failure
costs nothing and proves nothing about a family.

### V1. Approvals API (identity, environment, run, attempt, comment)

| # | Check | Pass only if |
|---|---|---|
| V1.1 | `GET /repos/{repo}/actions/runs/{run_id}/approvals` from the `execute` job with `GITHUB_TOKEN` and `actions: read` | HTTP 200 and a JSON array |
| V1.2 | Entry for the owner's approval | `user.login` and `user.id` equal the anchor approver; `environments[].name` contains `gcp-candidate`; `state` is `approved` |
| V1.3 | Comment | `comment` equals the exact text typed at approval, byte for byte after trimming |
| V1.4 | Build environment approval | appears as a separate entry naming `gcp-candidate-build` and is not counted for `gcp-candidate` |
| V1.5 | Negative: approval with a wrong comment (another image ID) | the job refuses with `approval_not_bound` and runs nothing |

### V2. Re-run behaviour (no reuse across attempts or runs)

| # | Check | Pass only if |
|---|---|---|
| V2.1 | Re-run of the failed `execute` job (attempt 2) | GitHub asks for a new approval of `gcp-candidate`; if it does not, the job must refuse because no comment names attempt 2 |
| V2.2 | Approval of attempt 2 with the attempt-1 comment | refused, `approval_not_bound` |
| V2.3 | Listing in attempt 2 | shows the attempt-1 entry too; it is ignored (its comment names attempt 1) |
| V2.4 | A new run (another run ID) | the earlier run's approvals never appear in its listing, or are ignored by comment |

**Added on 2026-12-23, for future runs only:** V2.5, in doc 79 §2. The criteria above are unchanged; V2.3 was not passed (doc 78 §3).

### V3. Cryptographic identity of the rebuild

| # | Check | Pass only if |
|---|---|---|
| V3.1 | Two builds in the `build` job | equal config digest, manifest digest and layer digests (no `build_not_reproducible`) |
| V3.2 | Rebuild in the `execute` job, another runner | image ID and artifact digest equal to the `build` job outputs |
| V3.3 | Loaded image | Docker's reported ID equals a verified content address of the archive SG3 read (`id_kind` recorded) |
| V3.4 | Executed image | the `docker run` argument is that ID, with `--pull=never`; SG5 resolved the same manifest and platform |
| V3.5 | Negative: one byte changed in the context between jobs (a separate commit is impossible within one run, so this is a fault-injection test of the code path, offline) | refused, `rebuild_divergent` |

**Proposed on 2026-12-23, for future runs only:** V3.7, in doc 81 §8. The criteria above are unchanged; V3.1 cannot be assessed since each B2 job
builds once (doc 58, item b). **V3.7 approved by the owner on 2026-12-23** (D3), prospectively, with three independent and identical builds.

### Assumptions the first run will settle [H]

- Docker on `ubuntu-24.04` runners supports `--output type=docker,dest=…,rewrite-timestamp=true` with the default
  builder, and the archive carries an OCI `index.json` (so a manifest digest exists). If not, the record is
  invalid and the run refuses; the alternative (a `docker-container` builder) is a separate decision.
  **Update 2026-12-23 (doc 67):** by its source, the runner's default setup does not support it; it needs the
  containerd image store, now turned on by the pipeline. The first real build with it is still pending.
- The scanner database listing format (`DB_LISTING`) and `grype db import` behave as assumed.
- The approvals listing fields are as documented.

If V3 fails because builds are not reproducible, B2 refuses every run; then B1 (transfer of the archive between
jobs with digest verification) is presented with measured costs and risks before any implementation (owner
condition of 2026-12-16).

## 5. Not done here

No specification, build authorization, grant or anchor; no template installation or environment creation (after
R0 is integrated, per the owner); no real build, scan, approval or run.
