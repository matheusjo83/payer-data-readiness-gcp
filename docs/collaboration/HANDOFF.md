# Handoff

Last verified state: 2026-12-11T14:05-03:00 (Claude Code, Opus 5.5) — third brief (A-06): v0.3.0
offline in progress on draft PR #1.

## Where things are

- Remote `origin` = github.com/matheusjo83/payer-data-readiness-gcp (public, MIT). `main` at
  `bbbe43a`, tag `v0.2.0` + release. Ruleset `protect-main`: no deletion, no force push, PR
  required, required checks `python`, `terraform`, `checkov` (strict).
- Branch `v0.3.0-offline` pushed; **draft PR #1** to `main` (stays draft until 0.3-01…0.3-07 meet
  their offline acceptance). CI on the PR: python, terraform, checkov (isolated, no network).
- v0.3.0 status per item: doc 04 (done 0.3-01, 0.3-08…0.3-12; partial 0.3-04, 0.3-07; pending
  0.3-02, 0.3-03, 0.3-05, 0.3-06 — offline, next in order).
- Open decisions for the owner: C1 cap 4.5 h proposal (doc 06), ADR 0013 after G-08 (plan doc 24,
  USD 0.65), SD-02 (doc 25).
- Upstream read-only clone: only in a session scratch directory (never committed); recreate with
  `git clone --depth 1 --branch v3.10.0` and check the commit against `upstream.lock`.

## Authorizations

- Granted: A-01…A-05; A-06 (third brief): C1 cap ≤ 5 h offline only; ADR 0013 stays proposed;
  SD-02 no forced override; GitHub activity in this repository (branches, pushes, PRs, offline CI,
  integration of PRs meeting acceptance, tags/releases of completed offline versions).
- Not granted: any GCP login or call (G-04…G-15), real WIF, APIs, billing, apply, authenticated
  plan, watchdog or cleanup real runs, authenticated spikes, campaigns, spend; paid GitHub
  features; changes to the original, AWS or Azure repositories; "My First Project".

## Tests run (2026-12-11, branch `v0.3.0-offline`)

- `python3 -m unittest discover -s tests` → 214 tests OK (15 modules).
- `PDR_CHECKOV=separate tools/terraform/check.sh --mutations` → OK (8/8 mutations; guardrails also
  with `profiles/guardrails/c1.tfvars`); `tools/terraform/checkov-isolated.sh` → 95/0/23, network
  isolation verified locally and on GitHub runners.
- `check_repo`, `check_provenance`, `check_terraform`, `check_workflows`, `iam/check_policy` → 0.
- `tools/spikes/s02_slot_drill.sh` (local Docker) → evidence `docs/evidence/v0.3.0/s02-slot-drill.json`.

## Toolchain

`tools/terraform/install.sh` installs into `.tools/` (gitignored). TFLint plugins in
`.tools/tflint-plugins` when run through `check.sh`.

## Do not touch

The owner's local AWS checkout (`payer-data-readiness-aws`, branch
`cleanup-workflow-lease`, uncommitted changes from another agent) and the original project's checkout.
