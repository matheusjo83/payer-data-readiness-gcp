# Handoff

Last verified state: 2026-12-11T15:30-03:00 (Claude Code, Opus 5.5) — fourth brief (A-07): v0.3.0
offline in progress on draft PR #1.

## Where things are

- Remote `origin` = github.com/matheusjo83/payer-data-readiness-gcp (public, MIT). `main` at
  `bbbe43a`, tag `v0.2.0` + release. Ruleset `protect-main`: no deletion, no force push, PR
  required, required checks `python`, `terraform`, `checkov` (strict).
- Branch `v0.3.0-offline` pushed; **draft PR #1** to `main`. Stays draft: 0.3-06 (images, SBOM,
  scan) pending; 0.3-02, 0.3-04, 0.3-05 partial (their GCP-dependent parts cannot be done offline).
- v0.3.0 status per item: doc 04 (done 0.3-01, 0.3-03, 0.3-07, 0.3-08…0.3-12; partial 0.3-02,
  0.3-04, 0.3-05; pending 0.3-06).
- Open for the owner: C1 cap 4h30 (candidate profile; no duration margin, doc 06), ADR 0013 (after
  G-08), G-08 request (doc 24 §8: dedicated spike project recommended, envelope USD 1.67), SD-02
  (exposure reduction, doc 25), Actions settings recommendations (doc 25).
- Upstream read-only clone and the benchmark environment: only in a session scratch directory
  (never committed); recreate with `git clone --depth 1 --branch v3.10.0`, check the commit
  against `upstream.lock`. The benchmark uses compose project `pdrbench` only.

## Authorizations

- Granted: A-01…A-06; A-07 (fourth brief): 4h30 as a C1 candidate (5 h stays traceable, 6 h
  default), G-08 plan approved as a basis **without execution**, SD-02 accepted temporarily,
  GitHub activity on this repository (branch, commits, push, PR #1, offline CI, integration after
  the offline acceptance and the 12-point list, then tag/release).
- Not granted: any GCP login or call (G-04…G-15), APIs, billing, projects, Firestore, buckets,
  service accounts, real WIF, authenticated plan, apply, watchdog or cleanup real runs,
  authenticated spikes, campaigns, any spend; "My First Project"; other repositories.

## Tests run (2026-12-11, branch `v0.3.0-offline`)

- `python3 -m unittest discover -s tests` → 272 tests OK (19 modules).
- `PDR_CHECKOV=separate tools/terraform/check.sh --mutations` → OK (8/8 mutations; guardrails with
  every profile in `profiles/guardrails/`); CI run on `f8c4d17`: python, terraform, checkov green.
- `check_repo`, `check_provenance`, `check_terraform`, `check_workflows`, `iam/check_policy` → 0.
- Local (Docker): `tools/spikes/s02_slot_drill.sh` (extended), `tools/spikes/s01_bearer_probe.py`,
  `tools/bench/c1_local.py` (3 runs; doc 06).

## Toolchain

`tools/terraform/install.sh` installs into `.tools/` (gitignored). TFLint plugins in
`.tools/tflint-plugins` when run through `check.sh`.

## Do not touch

The owner's local AWS checkout (`payer-data-readiness-aws`, now on branch `breakglass-offline`,
worked on by another agent) and the original project's checkout.
Also the stopped `payer-*` containers and images on this machine (another local stack of the
upstream): upstream code hard-codes `payer-fhir-gateway`, so local runs go through the docker shim
with an explicit map (`tools/bench/c1_local.py`), never with plain `docker` on PATH.
