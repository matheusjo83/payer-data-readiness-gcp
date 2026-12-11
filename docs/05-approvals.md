# 05. Approvals, gates and open decisions

Status: register, updated 2026-12-11 with the owner's approval brief (A-02, A-03, Q-01…Q-10);
v0.2.0 offline work done under A-03 (new open decisions Q-17, Q-18).

No implicit authorization replaces a gate. An authorization covers only what it names, in the
session or campaign it names. GCP spend to date: **USD 0.00** (no GCP account action at all).

## 1. Authorizations

| ID | Date | Granted by | Scope | Record |
|---|---|---|---|---|
| A-01 | 2026-12-11 | owner | Read public original and AWS repositories; inspect local files; read official GCP documentation and public prices; architecture analysis; ADRs; security and cost planning; backlog; article methodology; local documentation and planning files; initial structure in an independent directory without overwriting | discovery brief §26 |
| A-02 | 2026-12-11 | owner | **G-00, partial and local only:** review the discovery files; incorporate the owner's decisions; update ADRs, backlog and docs; review ignored files; check secrets and licences; validate provenance; **first local commit** after those checks | approval brief §13 |
| A-03 | 2026-12-11 | owner | **v0.2.0 offline development:** Terraform code, modules, parameterized configuration, local tests, mocks, static validation, documentation, workflow templates without authenticated execution, security and control components testable locally. No per-change approval needed inside this scope. Local commits are part of the scope (the closing report lists them) | approval brief §14, §16 |

**Not authorized (state on 2026-12-11, approval brief §15):** remote repository creation; push;
authenticated GCP calls; logging in to the GCP account; creating projects, service accounts,
buckets, databases, VMs or Cloud Run services; real WIF configuration; enabling APIs; changing
existing resources; any change to the existing project "My First Project"; billing
configuration; `terraform apply`; any `terraform plan` that needs cloud authentication; real
infrastructure; real campaigns; any spend; changes to the original, AWS or Azure repositories.
GCP spend must stay at USD 0.00.

Note: the local `git init` (no remote) predates A-02; A-02 keeps it.

## 2. Gates

| Gate | What it authorizes | Prerequisites | Status |
|---|---|---|---|
| G-00 | First commit (local), GitHub repository creation, push, branch protection | owner review of v0.1.0 | **partial: first local commit authorized (A-02); remote, push and protection pending** |
| G-01 | Architecture (ADR 0001–0009) | this package | **conditionally approved** (Q-04): spikes S-01..S-03 still required |
| G-02 | Region | availability check (doc 16) | **approved: us-central1** (Q-02); quota check still at G-04 |
| G-03 | Budget and its split | doc 06 | **approved as planning figures** (Q-07); no spend authorized |
| G-04 | GCP project creation (control + campaign) and billing link | G-01..G-03, Q-03 answered | pending |
| G-05 | Bootstrap apply | G-04, reviewed plan | pending |
| G-06 | State backend creation / migration | G-05 | pending |
| G-07 | WIF pool, provider and the isolated authentication test | G-05, test identity lifecycle written | pending |
| G-08 | IAM policies (service accounts, custom roles, bindings) | static, mutation and simulated negative tests green (v0.2.0) | pending |
| G-09 | Terraform plan against GCP (per root, per occasion) | — | pending |
| G-10 | Terraform apply (per root, per occasion) | reviewed plan digest | pending |
| G-11 | Cleanup in execute mode; watchdog in act mode (separately) | offline tests (v0.2.0), dry-run evidence, then a minimal real cleanup test (brief §5) | pending |
| G-12 | Image publication | SBOM and scan reviewed | pending |
| G-13 | C1 | doc 14 checklist complete, estimate ≤ USD 3.00 target with margin | pending |
| G-14 | Each further campaign (spikes on GCP, performance, failure) | C1 report and reconciliation; its own budget line (doc 06) | pending |
| G-15 | Release | release gate file | pending |

## 3. Owner decisions (2026-12-11, approval brief §2)

| ID | Decision | Resolution | Where it is applied |
|---|---|---|---|
| Q-01 | Upstream baseline | **v3.10.0 `659ffa0de138ac3d9293a1387317a6646c96acaa`.** A future alignment of AWS, Azure and GCP to one baseline is required before the definitive comparative campaign; the AWS baseline is **not** changed here (it belongs to that repository) | `upstream.lock`, ADR 0002, doc 02, doc 13 |
| Q-02 | Region | **us-central1.** Resources stay in the same region; any exception documented and justified | doc 03 §6, Terraform `region` validation |
| Q-03 | GCP organization | **Resolved: "No organization"** (owner checked the console). An existing project "My First Project" (charges shown BRL 0.00) must not be reused, modified or deleted. No organization is created. No design may depend on IAM Deny, organization policies or anything else that needs an organization. Compensating controls are never presented as equivalent to organizational controls without evidence | ADR 0010, doc 07 §6, doc 18, doc 15 RG-01 |
| Q-04 | Architecture | **Conditionally approved** serverless hybrid: Cloud Run Jobs (pipeline), Cloud Run services with sidecars (HAPI + gateways, subject to spike S-03), Cloud SQL PostgreSQL 16, GCS lakehouse, DuckDB/DuckLake/dbt/Splink unchanged, Workflows, Compute Engine + Compose as the 1x control, private communication without NAT or public IP where feasible. HAPI kept; Cloud Healthcare API is not an automatic substitute. Conceptual approval: spikes, tests and validations still required | ADR 0001, 0005, 0006, 0009, doc 19 |
| Q-05 | Reuse of AWS code | **Approved for cloud-neutral components**, each recorded with source repository, commit, path, licence, changes, justification and GCP limitations. Code from open branches or PRs only with its state named. Source repositories are never modified | ADR 0011, doc 17 |
| Q-07 | Budget | **USD 50.00 cumulative** for the whole GCP experiment (not per campaign, not per day), split as planning figures: bootstrap and control plane 3.00; C1 5.00; spikes and equivalence 7.00; performance and scalability 15.00; failures, recovery and cleanup 10.00; reserve (not authorized) 10.00. Each real campaign needs its own authorization. Free tier, credits and discounts are never a condition of viability; if credits exist, gross, credit-eligible, credits consumed, net and projection without credits are reported separately | ADR 0012, doc 06, `cost/cost-model.json` |
| Q-08 | C1 failure handling | **Operational target USD 3.00 + emergency margin USD 2.00 = planned C1 limit USD 5.00.** The margin is only for failure recovery, safe shutdown and cleanup; a needed cleanup is never stopped because the target was reached; any overrun is an incident (cause, financial impact, resources, prevention). Budgets and billing alerts are not instant financial blocks | ADR 0012, doc 06, doc 11, doc 14 |
| Q-10 | Project separation | **Approved: permanent control project + temporary campaign project.** Control holds the independent safety, watchdog, lease, audit and shutdown mechanisms; deploy and run identities must have no permission to modify, delete or disable them; the isolation must be validated, especially without an organization | ADR 0003, ADR 0010, doc 07, `infra/iam/policy.json` |

Also required by the brief (not a question): security baseline §3 (WIF + OIDC, no SA keys, no
HMAC keys, numeric owner/repository IDs, `main` only for infrastructure, one SA per
responsibility, negative tests), spikes §4, cleanup/lease/watchdog §5, equivalence classes §6,
performance method §7, FinOps §8, multi-agent rules §9, CI §11, article evidence §12.

## 4. Decisions still open (need the owner)

| ID | Decision | Recommendation |
|---|---|---|
| Q-06 | DuckLake data path if the token spike (S-01) fails: gcsfuse volume vs HMAC key (a long-lived key) | gcsfuse. **HMAC is not authorized** (brief §3, §4.1) and would need an explicit risk acceptance |
| Q-09 | Automatic billing disable on budget | no; alerts + watchdog + TTL instead (brief Q-08 already says budgets are not blocks) |
| Q-11 | Repository public under MIT like the others; evidence publication policy as AWS | approve together with the rest of G-00 |
| Q-12 | Effort tracking by session timestamps in the work log | approve (practice continues meanwhile) |
| Q-13 | Control-plane line USD 3.00 vs its estimated running cost (doc 06 §4): it covers a limited number of months | create the control project only at G-04, keep it only while campaigns are active, and re-allocate from the reserve if the calendar runs longer |
| Q-14 | Egress for the G-A control VM (upstream Compose pulls images and calls tx.fhir.org): an exception to "no NAT, no public IP" is likely needed | ephemeral external IP with deny-all ingress, only during the 1x control run, documented as the single exception (ADR 0006) |
| Q-15 | Integration of the v0.2.0 work branch into `main` (local) | fast-forward after the owner's review |
| Q-16 | Terraform CLI (BUSL 1.1) vs OpenTofu (MPL 2.0) | Terraform, as the AWS project, for comparability; recorded in the licence review (doc 17 §3) |
| Q-17 | Watchdog hard age cap default **6 h** (was 8 h in v0.1.0): with 8 h the forged-registry path of C1 is estimated at USD 5.71, over the 5.00 limit; with 6 h, 4.52. A campaign needing more than 6 h of infrastructure requires the owner to raise the cap in the guardrails root first | approve 6 h as the default (implemented in v0.2.0, doc 11 §2, doc 06) |
| Q-18 | PyYAML (CI) and Checkov are pinned by version, not by hash (Terraform and TFLint by SHA-256) | accept for v0.2.0 offline CI; add a hashed requirements file before any workflow gets cloud access (G-07) |
