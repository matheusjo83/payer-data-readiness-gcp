# 16. Manual configuration needed from the owner (none done yet)

Status: checklist for the owner; nothing done in GCP yet except the organization check (Q-03).

Each item is done by the owner, or by an agent only under the named gate.

| # | Action | Where | Gate |
|---|---|---|---|
| 1 | ~~Answer: is there a Google Cloud organization on the account?~~ **Done 2026-12-11: "No organization"**; an existing project "My First Project" is left untouched | console | Q-03 |
| 2 | Choose / confirm the billing account; record currency and tax handling (gross USD figures here) | console → Billing | G-04 |
| 3 | Create two **new** projects, control and campaign (IDs chosen by the owner, kept private), with no parent (no organization). Never reuse "My First Project" | console or `gcloud` | G-04 |
| 3a | After the Compute Engine API is enabled, delete the auto-created `default` network in both projects (no organization policy can prevent it); preflight fails if it exists | console or `gcloud` | G-05 |
| 4 | Link billing to both projects | console | G-04 |
| 5 | Create budgets (USD 1/2/3/5 for C1 and 25/40/50 cumulative) with e-mail notification; they alert, they do not block | console → Billing → Budgets | G-04 |
| 6 | Enable the required APIs (list produced by the bootstrap plan) | bootstrap | G-05 |
| 7 | Check regional availability and quotas in the chosen region (Cloud SQL, Cloud Run, Workflows, Scheduler) | console → Quotas | G-02 |
| 8 | Create the GitHub repository `payer-data-readiness-gcp`, ruleset protecting `main` (no force push, required checks, no bypass) | GitHub | G-00 |
| 9 | Create environments `gcp-campaign` (reviewer), `gcp-campaign-run`, `gcp-campaign-cleanup`, `gcp-audit`, `gcp-publish` (reviewer), `gcp-oidc-check`, restricted to `main` | GitHub | G-07 |
| 10 | Add environment secrets: provider resource name, SA emails, project IDs | GitHub | G-07 |
| 11 | Run the bootstrap locally with own credentials (`gcloud auth application-default login`), never a key file | workstation | G-05 |

Not needed and not to be done: service account keys; Owner/Editor grants to automation; NAT;
public IPs on Cloud SQL; billing-disable automation (unless Q-09 changes).
