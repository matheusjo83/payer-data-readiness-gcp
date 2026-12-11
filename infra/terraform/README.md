# Terraform (v0.2.0, offline)

Status: written and tested offline (v0.2.0). Never planned or applied against GCP: that needs gates
G-05 (bootstrap), G-09/G-10 (plan and apply) in docs/05-approvals.md.

```
infra/terraform/
  roots/bootstrap/    APIs, state and evidence buckets, Editor removal from the default compute SA, budgets
                      (owner-applied; never destroyed by workflows)
  roots/guardrails/   service accounts, custom roles, bindings, WIF pool/provider, registry, watchdog
  roots/campaign/     per-deployment resources; state prefix campaigns/<deployment_id>/
  modules/            network, cloudsql, run-job, run-service, gcs-bucket, registry, secrets, workflows,
                      watchdog, wif, iam, compute-vm (each with a `posture` output for tests)
  profiles/           c1-smoke, c2-benchmark, control-g-a (sizes tested against cost/cost-model.json)
  roots/*/tests/      terraform test with mock providers
```

Versions are exact pins (Terraform 1.17.3, google 8.12.0, random 3.9.1); the roots' lock files are
committed. The `gcs` backend block is empty: bucket and prefix come from `-backend-config` at run
time, never from the repository. Identity and IAM come from `infra/iam/policy.json` (single source
of truth).

Checks: `tools/terraform/check.sh [--mutations]` and `python3 tools/checks/check_terraform.py`
(results and limits: docs/09-test-strategy.md §3–4). See docs/10-campaign-lifecycle.md §5.
