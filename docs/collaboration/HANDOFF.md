# Handoff

Last verified state: 2026-12-11T20:00-03:00 (Claude Code, Opus 5.5) — sixth brief (A-09): hybrid
lease offline (doc 26), images 0.3-06 done offline (doc 27), **authenticated S-01 run and cleaned
up** (doc 28; project `DELETE_REQUESTED`, billing off, credentials of `~/.config/pdr-s01-gcloud`
revoked), offline studies (doc 29). Next: push, CI, the 14-point checklist, PR #1 integration and
tag v0.3.0; G-08 and S-01 cost reconciliation (read-only, from 2026-12-12T20:40Z and T22:42Z).
**No GCP provisioning until a specific new authorization.**

After v0.3.0 (main `8f7a94e`, tag `v0.3.0`, release published): local branch `v0.4.0-offline`
(not pushed) with 0.4-03 evidence export and the bootstrap authorization package (doc 30).

## Where things are

- Remote `origin` = github.com/matheusjo83/payer-data-readiness-gcp (public, MIT). `main` at
  `bbbe43a`, tag `v0.2.0` + release. Ruleset `protect-main`: no deletion, no force push, PR
  required, required checks `python`, `terraform`, `checkov` (strict).
- Branch `v0.3.0-offline` pushed; **draft PR #1** to `main`. Stays draft: 0.3-06 (images, SBOM,
  scan) pending; 0.3-02, 0.3-04, 0.3-05 partial (their GCP-dependent parts cannot be done offline).
- v0.3.0 status per item: doc 04 (done 0.3-01, 0.3-03, 0.3-07, 0.3-08…0.3-12; partial 0.3-02,
  0.3-04, 0.3-05; pending 0.3-06).
- Open for the owner: ADR 0013 decision (recommendation: Firestore with controls; doc 24 §10),
  C1 cap 4h30 (candidate; triple-fault path 5.25 > 5.00, doc 06), SD-02 (doc 25), G-08 cost
  reconciliation, the S-01 real-validation plan (doc 19; separate authorization).
- Upstream read-only clone and the benchmark environment: only in a session scratch directory
  (never committed); recreate with `git clone --depth 1 --branch v3.10.0`, check the commit
  against `upstream.lock`. The benchmark uses compose project `pdrbench` only.

## Authorizations

- A-09 (sixth brief): S-01 authenticated — **used and closed** 2026-12-11 (doc 28 §9). Still in
  force: the read-only billing query for G-08/S-01 reconciliation (≥ 24 h after each deletion; no
  export, no BigQuery, no resources); PR #1 integration and the v0.3.0 tag after the 14-point
  checklist. Everything else blocked (A-09 §18).

- A-08 (fifth brief): G-04/G-08 for the lease spike only — **used and closed** 2026-12-11
  (doc 24 §10). The temporary project can be undeleted for 30 days [D]; nothing else to remove.
  Pending: cost reconciliation (ledger entry `pending`; billing account in BRL) ≥ 24 h after.
  Isolated gcloud config `~/.config/pdr-g08-gcloud` has no credentials; its journal and logs
  stay local (redacted copies in `docs/evidence/v0.3.0/g08/`).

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
