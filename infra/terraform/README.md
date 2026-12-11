# Terraform (planned layout, nothing written yet)

```
infra/terraform/
  roots/bootstrap/    state bucket, projects' API enablement, budgets (owner-applied; never destroyed by workflows)
  roots/guardrails/   service accounts, custom roles, bindings, WIF pool/provider, watchdog
  roots/campaign/     per-deployment resources; state prefix campaigns/<deployment_id>/
  modules/            network, cloudsql, run-job, run-service, gcs, registry, secrets, workflows, watchdog, wif, iam
  profiles/           c1-smoke, c2-benchmark, control-g-a (mapped to cost/cost-model.json)
  tests/              terraform test with mock providers
```

See docs/10-campaign-lifecycle.md §5.
