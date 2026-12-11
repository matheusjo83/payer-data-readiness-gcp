# payer-data-readiness-gcp

GCP implementation of https://github.com/matheusjo83/payer-data-readiness. See AGENTS.md (shared
multi-agent rules: pre-change checklist, forbidden destructive git commands, handoff and work log).

## Rules

- Discovery and design first; alternatives with a recommendation; decisions as ADRs approved by
  the owner. No authorization is implied: check docs/05-approvals.md gates.
- No GCP call, provisioning, Terraform plan/apply/destroy against GCP, push, remote creation,
  workflow run, image publication or secret configuration without the named gate. Local commits
  only within an authorization that covers them (A-02, A-03).
- The account has no GCP organization (Q-03): never depend on IAM Deny or organization policies;
  never present a compensating control as equivalent; never touch the project "My First Project".
- Never create service account keys or HMAC keys; never grant Owner/Editor to automation.
- Never assume free tier or credits; estimates are gross list prices; label every figure
  measured, estimate, hypothesis or pending. USD 50 is cumulative for the whole experiment.
- Upstream pinned by tag and SHA only (upstream.lock); never consume upstream main.
- Do not re-implement upstream work or change its thresholds, quality gates or FHIR semantics.
- Synthetic data only; no HIPAA/CMS/production claims; no project numbers, SA emails or endpoints
  in public files.
- Do not touch the AWS repository or the owner's local AWS checkout (another agent works there).
- Communication with the owner may be in Portuguese; repository content in English.

## Commands (offline)

- `python3 -m unittest discover -s tests`
- `python3 tools/checks/check_repo.py` and `python3 tools/checks/check_provenance.py`
- `python3 tools/cost/estimate.py --json cost/estimate.json`
