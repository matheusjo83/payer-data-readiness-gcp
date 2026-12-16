# payer-data-readiness-gcp

Google Cloud implementation, in planning, of
[Payer Data Readiness](https://github.com/matheusjo83/payer-data-readiness). It is developed
independently of the [AWS implementation](https://github.com/matheusjo83/payer-data-readiness-aws)
and reuses its lessons where they apply.

> **Status: GCP v0.2.0 (offline) approved conditionally and released as a technical release
> (2026-12-11). No real cloud validation has been performed.**
> Nothing is deployed. No GCP project exists for this work. GCP spend: USD 0.00.
> All data is synthetic. This project makes no HIPAA, CMS or production-readiness claim.

Start with [docs/status.md](docs/status.md), then [docs/05-approvals.md](docs/05-approvals.md).

## Commands (offline)

- `python3 tools/cost/estimate.py [--json cost/estimate.json] [--set SCENARIO.PARAM=VALUE]` — cost
  scenarios from snapshot list prices; exit 1 if a scenario exceeds its allocation.
- `python3 -m unittest discover -s tests` — unit tests (standard library; PyYAML for the workflow tests).
- `python3 tools/checks/check_repo.py` — JSON, links, identifiers and secrets, workflow guards, status lines.
- `python3 tools/checks/check_provenance.py` — reuse ledger, upstream pin, price snapshots, licences.
- `python3 tools/checks/check_terraform.py`, `python3 tools/checks/check_workflows.py`,
  `python3 tools/iam/check_policy.py` — Terraform, workflow and IAM policies.
- `tools/terraform/install.sh` then `tools/terraform/check.sh [--mutations]` — pinned toolchain;
  fmt, validate without backend, `terraform test` with mock providers, TFLint, Checkov.

## Documents

| Doc | Content |
|---|---|
| [00](docs/00-project-context.md) | Discovery: upstream, AWS state, transferable learnings |
| [01](docs/01-objectives-and-scope.md) | Objectives and scope |
| [02](docs/02-upstream-baseline.md) | Upstream baseline |
| [03](docs/03-architecture.md) | Architecture, alternatives, diagram, service justification, region |
| [04](docs/04-release-plan.md) | Backlog by version |
| [05](docs/05-approvals.md) | Authorizations, gates, decisions |
| [06](docs/06-cost-model.md) | Cost model |
| [07](docs/07-security-and-guardrails.md) | Security model and guardrails |
| [08](docs/08-equivalence-methodology.md) | Equivalence method and matrix |
| [09](docs/09-test-strategy.md) | Test strategy |
| [10](docs/10-campaign-lifecycle.md) | Lifecycle, lease, Terraform state |
| [11](docs/11-cleanup-and-recovery.md) | Cleanup, watchdog, emergency |
| [12](docs/12-workload-identity.md) | Workload Identity Federation |
| [13](docs/13-article-methodology.md) | Article methodology |
| [14](docs/14-experiment-protocol.md) | Experiment protocol and C1 |
| [15](docs/15-limitations.md) | Risks and limitations |
| [16](docs/16-manual-configuration.md) | Manual configuration |
| [17](docs/17-reuse-ledger.md) | Reuse ledger and licence review |
| [18](docs/18-threat-model.md) | Threat model (no organization) |
| [19](docs/19-technical-spikes.md) | Mandatory technical spikes |
| [adr/](docs/adr/README.md) | ADRs |

## Licence

Intended MIT, like the upstream and AWS repositories (decision Q-11); no licence file until approved.

<!-- T8 N3 probe: harmless test change, never merged. -->
