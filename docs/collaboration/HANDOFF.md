# Handoff

Last verified state: 2026-12-11T13:05-03:00 (Claude Code, Opus 5.5) — v0.2.0 offline complete.

## Where things are

- Directory: `/home/matheusjo/repositories/payer-data-readiness-gcp`.
- `main`: G-00 local commit `a486f98`. Branch `v0.2.0-offline`: three local commits on top
  (Terraform/IAM/WIF; lifecycle/FinOps/CI; docs). **Not merged into `main`** (Q-15). **No remote,
  no push.**
- v0.2.0 items 0.2-01…0.2-13 done offline (doc 04). Evidence: docs/evidence/v0.2.0; test inventory,
  offline-versus-authenticated table, mock limitations and Checkov triage: doc 09 §3–4.
- Next activity: owner review of the branch; then v0.3.0 offline or the G-00 remainder.

## Authorizations

- Granted: A-01 (planning), A-02 (G-00 partial, local commit), A-03 (v0.2.0 offline).
- Not granted: remote, push, any GCP action or login, real WIF, APIs, billing, apply, plan with
  cloud authentication, campaigns, spend; changes to original, AWS or Azure repositories; any use
  of the project "My First Project".

## Tests run (2026-12-11, this branch)

- `python3 -m unittest discover -s tests` → 128 tests OK (PyYAML 6.0.3 present locally).
- `tools/terraform/check.sh --mutations` → fmt, validate, 42 `terraform test` runs, TFLint 0,
  Checkov 95 passed / 0 failed / 23 justified skips, 8/8 mutations detected.
- `check_repo`, `check_provenance`, `check_terraform`, `check_workflows`, `iam/check_policy` → 0 findings.
- `python3 tools/cost/estimate.py --json cost/estimate.json` → reproducible; C1 2.44 (target 3.00).

## Toolchain

`tools/terraform/install.sh` installs into `.tools/` (gitignored). TFLint plugins in
`.tools/tflint-plugins` when run through `check.sh`.

## Do not touch

The owner's local AWS checkout `/home/matheusjo/repositories/payer-data-readiness-aws` (branch
`cleanup-workflow-lease`, uncommitted changes from another agent) and the original project's checkout.
