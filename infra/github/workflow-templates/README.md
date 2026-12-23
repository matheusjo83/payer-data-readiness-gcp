# Workflow templates (inactive)

Status: templates for v0.7.0 onwards; **inactive**. Nothing here runs: GitHub only runs files under
`.github/workflows/`. A template is copied there only after the gate named in its header is
approved in `docs/05-approvals.md`, in its own reviewed change.

| Template | GitHub environments (WIF condition) | Gate before activation |
|---|---|---|
| `campaign.yml` | `gcp-campaign`, `gcp-campaign-run`, `gcp-campaign-cleanup`, `gcp-audit` | G-08 (and the campaign's own authorization) |
| `cleanup.yml` | `gcp-campaign-cleanup`, `gcp-audit` | G-08 |
| `audit.yml` | `gcp-audit` | G-08 |
| `publish.yml` | `gcp-publish` | G-07 |
| `candidate.yml` | `gcp-candidate` (no WIF, no `id-token`) | A24A-SIGN.3-GH activation decision (doc 56 §7); rules C1–C8 |
| `candidate-v2.yml` | `gcp-candidate-build`, then `gcp-candidate` (no WIF, no `id-token`; `actions: read` on `execute`) | ADR 0019 acceptance; owner installs it over `.github/workflows/candidate.yml` (doc 56 §11); rules C1–C10; the current version adds the check of the gate against the anchor (doc 80) |

Rules, enforced by `tools/checks/check_workflows.py` (tests in `tests/test_check_workflows.py`):
`workflow_dispatch` only; `id-token: write` only on jobs bound to an environment that the WIF
provider condition admits for that file; every token job restricted to `refs/heads/main`; WIF from
repository variables (`vars.PDR_WIF_PROVIDER`, `vars.PDR_SA_*`), never a key; actions pinned by
commit SHA; a non-cancelling concurrency group; a timeout on every job. The environments carry the
protection rules (required reviewer: the owner), configured only under gate G-07.

The `PDR_GATE_*` variables are an additional, visible interlock: each token job fails first unless
the variable for its gate is set to `approved`. They are not a security boundary (anyone with
repository admin can set them); the WIF condition and the environment protection rules are.
