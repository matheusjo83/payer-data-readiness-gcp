# 17. Reuse ledger and licence review

Status: living register (ADR 0011), 2026-12-11.

Every artifact taken or adapted from another repository is listed here with its source, so effort
and originality can be reported honestly (doc 13) and licences respected (ADR 0011, Q-05).
`tools/checks/check_provenance.py` verifies that each copied file carries a provenance header
naming the same source repository and commit.

## 1. Copied or adapted code

Source repository for every row: `matheusjo83/payer-data-readiness-aws`, licence **MIT**,
Copyright (c) 2026 Matheus Julio de Oliveira (notice kept in each file header).

| Date | Local file | Source path @ commit | Source state | Changes | Justification | GCP limitations |
|---|---|---|---|---|---|---|
| 2026-12-11 | `tools/security/patterns.py` | `tools/security/patterns.py` @ `11c345adf06981a7af3a1e9c9f207067efbde64c` | `main`, merged | AWS shapes replaced by GCP shapes; e-mail rule added; DETECT/REPLACE pairing kept | the same disclosure policy, proven structure | patterns are heuristic; new GCP identifier shapes need new rules |
| 2026-12-11 | `tools/checks/check_repo.py` | `tools/checks/check_repo.py` @ `11c345adf06981a7af3a1e9c9f207067efbde64c` | `main`, merged | untracked files included; ASL and AWS environment rules removed; GCP workflow guards and status-line rule added | same checks, already tested in AWS | guards are textual, not a workflow parser (see `check_workflows.py`) |
| 2026-12-11 | `tools/terraform/install.sh` | `tools/terraform/install.sh` @ `11c345adf06981a7af3a1e9c9f207067efbde64c` | `main`, merged | comments; pinned SHA-256 values re-verified against the official checksum files; Checkov installed from a hash-locked file with `--require-hashes --no-deps` (SD-01, v0.3.0) | same toolchain and versions as AWS, for comparability | checksum files' own signatures not verified (kept limitation) |
| 2026-12-11 | `lifecycle/pdr_lifecycle/lease.py` | `lifecycle/pdr_lifecycle/lease.py` @ `11c345adf06981a7af3a1e9c9f207067efbde64c` | `main`, merged (PR #11) | S3 conditional writes replaced by GCS generation preconditions; `S3Store` replaced by `GCSStore` (JSON API, injected transport and token); docstring rewritten for GCS (overwrite needs `objects.delete`) | the protocol (fencing by generation, takeover only with expiry and proven inactivity, ambiguity handling) is cloud-neutral and already reviewed | holders can delete the lease object (GCS overwrite permission); a deletion is a forced release detected at the next write; resource APIs take no fencing token |
| 2026-12-11 | `tests/test_lease.py` | `tests/test_lease.py` @ `11c345adf06981a7af3a1e9c9f207067efbde64c` | `main`, merged | fake store follows GCS preconditions; moto S3 test replaced by `GCSStore` tests over a fake transport; deletion and cleanup-vs-deploy tests added | same concurrency scenarios as AWS, for comparability | simulation only; a real conditional write is level A (G-08) |
| 2026-12-11 | `tools/security/sanitize.py` | `tools/security/sanitize.py` @ `11c345adf06981a7af3a1e9c9f207067efbde64c` | `main`, merged | docstring only | identical behaviour; kinds come from `patterns.py` | heuristic patterns (see `patterns.py`) |

## 2. Ideas and methods reused (no code copied)

| Date | Source | Path @ commit | What | How |
|---|---|---|---|---|
| 2026-12-11 | payer-data-readiness-aws | `docs/06-workload-contract.md` @ `1b8d7c1` | workload contract concept (`pdr-step`, interfaces table with a GCP column) | idea only |
| 2026-12-11 | payer-data-readiness-aws | `cost/estimate.py` @ `1b8d7c1` | cost-model-with-snapshot idea and `--set` overrides | idea only; `tools/cost/estimate.py` written new |
| 2026-12-11 | payer-data-readiness-aws | `docs/19`, `docs/20` @ `1b8d7c1` | lease requirements, validation levels S/P/M/A/C | method adapted to GCP |
| 2026-12-16 | payer-data-readiness-aws | environments, rulesets `protect-main` and `protect-release-tags`, `docs/evidence/v0.8.0/github-environments.md`, workflows `images.yml`, `regression.yml`, `equivalence.yml` @ `b5bf6eae9e` (read remotely) | environment with required reviewer, admin bypass off and `main`-only branch policy; `workflow_dispatch` workflows on hosted runners with SHA-pinned actions and short artifact retention | idea only; templates for BOUNDARY-GH (doc 54) |
| 2026-12-11 | payer-data-readiness-aws | `lifecycle/pdr_lifecycle/cleanup.py`, `watchdog.py` @ `11c345a` | plan/execute/verify stages, ownership cross-check, intent before destructive call | idea only; `cleanup.py`, `watchdog.py`, `inventory.py` written new for GCP (no AWS code) |
| 2026-12-11 | payer-data-readiness-aws | `AGENTS.md`, `docs/collaboration/*` @ `1b8d7c1` | collaboration protocol shape | adapted |
| 2026-12-14 | payer-data-readiness (upstream, v3.10.0) | `scripts/terminology_equivalence.py`, `scripts/evidence.py` @ `659ffa0` | `EXCEPT ALL` both ways; provenance classes of evidence facts | idea only; `tools/equivalence/` written new (doc 41) |

## 3. Licence review (2026-12-11)

| Component | Licence | Use here | Note |
|---|---|---|---|
| This repository | MIT (Q-11 approved 2026-12-11) | `LICENSE` | same text and holder as the upstream and AWS repositories; per-file provenance notices kept for copied code |
| Upstream `payer-data-readiness` | MIT | read-only reference, pinned | nothing copied |
| `payer-data-readiness-aws` | MIT | copies listed in §1 | notice kept per file |
| Python standard library | PSF | all tools and tests | — |
| Terraform CLI 1.17.3 (Q-16: kept) | Business Source License 1.1 (HashiCorp) | developer and CI tool, downloaded by `tools/terraform/install.sh` with SHA-256 verification; **not redistributed** (the binary is never committed or published) | the BUSL additional use grant permits this non-competitive use [H: legal reading, not legal advice]; OpenTofu (MPL 2.0) only with technical justification and a specific authorization |
| Terraform providers `hashicorp/google` 8.12.0, `hashicorp/random` 3.9.1 | MPL-2.0 | downloaded at `init`, pinned in committed lock files with hashes | compatible with Terraform 1.17.x (validated offline); not redistributed; checked by `check_provenance.py` |
| TFLint 0.66.0, ruleset google 0.41.0 | MPL-2.0 | lint, CI only | not redistributed |
| Checkov 3.4.14 | Apache-2.0 | static analysis, CI only, hash-locked with its 96 transitive dependencies (SD-01 closed for integrity; audit findings in doc 15) | not redistributed |
| cryptography 51.0.1, cffi 2.1.1, pycparser 3.12 | Apache-2.0 OR BSD-3-Clause; MIT-0; BSD-3-Clause | signature tests, CI only, hash-locked (doc 79) | not redistributed |
| PyYAML 6.0.3 | MIT | workflow checker, CI only, hash-locked | not redistributed |
| GitHub Actions (`actions/*`, `google-github-actions/auth`) | MIT / Apache-2.0 | pinned by commit SHA | referenced, not copied |
| Google price pages (snapshots) | Google site terms | text snapshots kept as evidence of the prices used | factual data with source URL and date; not redistributed as a product |
