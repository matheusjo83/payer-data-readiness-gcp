# Handoff

Last verified state: 2026-12-11T13:45-03:00 (Claude Code, Opus 5.5) — v0.2.0 integrated, published
(G-00 complete on GitHub, A-05); v0.3.0 offline items 0.3-08…0.3-12 done on a local branch.

## Where things are

- Remote: `origin` = github.com/matheusjo83/payer-data-readiness-gcp (public, MIT). `main` at
  `bbbe43a` (= `v0.2.0-offline`, fast-forward, history preserved), tag `v0.2.0`, release
  "v0.2.0 — offline infrastructure and controls (no cloud validation)". CI run 48824365300 green.
- `main` protected by ruleset `protect-main`: no deletion, no force push, pull request required,
  required checks `python` and `terraform` (strict). Free features only.
- Branch `v0.3.0-offline` (local only, **not pushed**): hash locks (SD-01), Firestore lease store
  spike S-04, docs 21 (gcsfuse) and 22 (control-VM egress), effort format test. Pushing it or
  opening a PR is outside A-05 unless the owner extends it.
- Branch `v0.2.0-offline` kept (identical to `main`).
- Next activity: owner review of the closing report; v0.3.0 items 0.3-01…0.3-07 (upstream fetch,
  adapters, local spikes) are offline and next in order.

## Authorizations

- Granted: A-01 (planning), A-02 (G-00 local), A-03 (v0.2.0 offline), A-04 (review and
  integration), A-05 (G-00 on GitHub only; offline backlog continues).
- Not granted: any GCP login or call (G-04…G-15), real WIF, APIs, billing, apply, authenticated
  plan, watchdog act mode, campaigns, spend; infrastructure secrets or workflows on GitHub; paid
  GitHub features; changes to the original, AWS or Azure repositories; "My First Project".

## Tests run (2026-12-11, branch `v0.3.0-offline`)

- `python3 -m unittest discover -s tests` → 192 tests OK (14 modules).
- `tools/terraform/install.sh` from a removed venv → Checkov reinstalled from the hash lock;
  `pip check` clean. `tools/terraform/check.sh --mutations` → OK in 125 s (Checkov 95/0/23).
- `check_repo`, `check_provenance`, `check_terraform`, `check_workflows`, `iam/check_policy` → 0
  findings; estimate reproducible (unchanged).

## Toolchain

`tools/terraform/install.sh` installs into `.tools/` (gitignored). TFLint plugins in
`.tools/tflint-plugins` when run through `check.sh`.

## Do not touch

The owner's local AWS checkout (`payer-data-readiness-aws`, branch
`cleanup-workflow-lease`, uncommitted changes from another agent) and the original project's checkout.
