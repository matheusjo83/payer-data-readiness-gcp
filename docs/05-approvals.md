# 05. Approvals, gates and open decisions

Status: register, updated 2026-12-11 with the owner's second approval brief (A-04, A-05; Q-06,
Q-09, Q-11…Q-18 resolved). All GCP gates (G-04…G-15) remain blocked.

No implicit authorization replaces a gate. An authorization covers only what it names, in the
session or campaign it names. GCP spend to date: **USD 0.00** (no GCP account action at all).

## 1. Authorizations

| ID | Date | Granted by | Scope | Record |
|---|---|---|---|---|
| A-01 | 2026-12-11 | owner | Read public original and AWS repositories; inspect local files; read official GCP documentation and public prices; architecture analysis; ADRs; security and cost planning; backlog; article methodology; local documentation and planning files; initial structure in an independent directory without overwriting | discovery brief §26 |
| A-02 | 2026-12-11 | owner | **G-00, partial and local only:** review the discovery files; incorporate the owner's decisions; update ADRs, backlog and docs; review ignored files; check secrets and licences; validate provenance; **first local commit** after those checks | approval brief §13 |
| A-03 | 2026-12-11 | owner | **v0.2.0 offline development:** Terraform code, modules, parameterized configuration, local tests, mocks, static validation, documentation, workflow templates without authenticated execution, security and control components testable locally. No per-change approval needed inside this scope. Local commits are part of the scope (the closing report lists them) | approval brief §14, §16 |
| A-04 | 2026-12-11 | owner | **v0.2.0 conditionally approved; Q-15 integration into `main`** after a final review (git status, concurrent changes, collaboration files, commits 411b5e9/95ffe4c/c54c9b7, the 23 Checkov skips, full regression, docs and evidence, secrets and provenance, this brief's decisions). History preserved; no branch with unintegrated work deleted | second approval brief §1 Q-15 |
| A-05 | 2026-12-11 | owner | **G-00 completion on GitHub only**, after A-04: create the public repository `payer-data-readiness-gcp` under the same owner as the other projects (stop if the name exists), using the existing GitHub authentication; configure the remote; push the reviewed commits; run offline CI only; configure the available branch protections; tag v0.2.0 after the checks pass; publish a technical release with no claim of real cloud validation. **Not:** authenticated infrastructure workflows, infrastructure secrets, GCP credentials, real WIF, paid GitHub features, pushes to the original, AWS or Azure repositories. Continued offline backlog work without per-item approval | second approval brief §5, §6 |
| A-06 | 2026-12-11 | owner | **Third brief.** (1) G-13: C1-specific cap of at most 5 h approved for offline implementation, configuration and tests only (6 h stays the global default); financial study of 4 h, 4.5 h, 5 h and 6 h required before any definitive change. (2) ADR 0013 stays proposed; offline study of GCS and Firestore with one suite; G-08 spike plan and estimate to be presented, not run. (3) SD-02: no forced override of Checkov's constraints; offline investigation; isolated Checkov job; resolution or a specific human approval before any authenticated workflow. (4) **GitHub, this repository only:** branches, pushes of reviewed commits, PRs, offline CI, integration of PRs meeting acceptance, tags and technical releases of completed offline versions, public documentation; main protection, PRs, checks, preserved history kept; no paid features. (5) v0.3.0 and later offline backlog items autonomously, within dependencies and gates. G-04…G-15 stay blocked. | §1–§14 of the brief |
| A-07 | 2026-12-11 | owner | **Fourth brief.** (1) G-13: C1 cap 4.5 h approved conditionally, as a **candidate** until a local benchmark (≥ 3 comparable runs) confirms operational viability; the approved 5 h configuration stays traceable; 6 h global default. (2) G-08 plan (doc 24) technically approved as a basis; **execution not authorized**; prerequisites, gate sequence and full cost including bootstrap required first. (3) ADR 0013 stays proposed; GCS existence marker and Firestore fencing to be studied offline. (4) SD-02 accepted as temporary debt during offline work; mitigation is exposure reduction, not a fix. (5) Retries: no automatic re-execution when acceptance is ambiguous. (6) Watchdog: more failure tests; break-glass procedure evaluated, no automatic bypass; dry-run only. (7) GitHub authorization continues; PR #1 stays draft until 0.3 items are complete; v0.3.0 tag/release after integration. G-04…G-15 stay blocked. | §1–§15 of the brief |

**Not authorized (state on 2026-12-11, approval brief §15; GitHub items since superseded by A-05 and A-06 for this repository only):** remote repository creation; push;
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
| G-00 | First commit (local), GitHub repository creation, push, branch protection | owner review of v0.1.0; publication review (doc 20) | **authorized (A-02 local commit; A-05 GitHub)** |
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
| G-13 | C1 | doc 14 checklist complete, estimate ≤ USD 3.00 target with margin; C1 cap ≤ 5 h (A-06, offline only; cap study doc 06) | pending |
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
| Q-06 | DuckLake data path fallback | **gcsfuse spike approved for study, preparatory implementation and offline tests only.** Evaluate workload-identity authentication, DuckDB/DuckLake compatibility, filesystem semantics, reads and writes, atomicity, concurrency, consistency, transactional integrity, catalog persistence, cache, memory, failure recovery and GCS operation costs. gcsfuse is not assumed POSIX-complete; no equivalence claim before experimental validation. **Permanent HMAC keys stay forbidden** | ADR 0004, doc 19 S-01, doc 21 |
| Q-09 | Billing disable | **Billing is never disabled automatically.** Financial shutdown comes from cleanup, watchdog, operational limits and controlled removal. Nothing may compromise other projects of the account or block recovery operations | doc 11 §3, ADR 0012 |
| Q-11 | Licence and publication | **MIT; public repository `payer-data-readiness-gcp` under the same owner.** Before publication: name availability, authenticated account, licences and attributions, full secret review including the whole history, ignored files, personal information, local user paths, account and project identifiers, credentials and tokens, evidence content, local memory files, data from other repositories. Never publish private agent memory, personal information, sensitive local configuration or documents about the owner's immigration process. Never overwrite an existing remote | `LICENSE`, doc 20 |
| Q-12 | Effort tracking | **Approved, structured:** human time when known; agent execution time when measurable; test, CI and (later) provisioning time; adaptation time; reused versus GCP-specific components; rework; technical blockers; incidents. Measured versus estimated kept apart; no retroactive invention; method compatible with AWS and Azure | doc 13 §6, `docs/collaboration/effort.md` |
| Q-13 | Control-plane line | **USD 3.00 approved** within the cumulative 50.00. The control plane stays active only while campaign safety needs it; backlog adds cumulative control-plane cost, budget-consumption projection, a definitive shutdown procedure, evidence export, a no-active-campaign check, and safe removal of control mechanisms after the activities end. Watchdog and cleanup are never removed while campaign resources depend on them; no automatic budget renewal assumed | doc 04 (0.8-06…0.8-08), doc 06 |
| Q-14 | Control VM egress | **Offline analysis only.** Alternatives without a permanent public IP or unnecessary NAT (pre-built images, Artifact Registry, Private Google Access, private service access, staging outside the campaign, a temporary egress exception only if indispensable), with costs, risks and comparability impact. No real network exception authorized | doc 22, ADR 0006 |
| Q-15 | Integration of v0.2.0 | **Approved after final review** (A-04) | this register §1 |
| Q-16 | Terraform or OpenTofu | **Terraform kept**, exact versions and lock files preserved, for consistency with AWS; version, licence, provider compatibility and redistribution limits documented. No OpenTofu migration without technical justification and specific authorization | doc 17 §3 |
| Q-17 | Watchdog cap | **Global default 6 h approved**, an independent protection even when labels or registry are missing, forged or inconsistent. Backlog: evaluate a 5 h cap for C1. Estimates revised for scheduler frequency, execution delay, failed invocations, retries, discovery time, cleanup time, asynchronous deletes, resources billing during shutdown and billing delay. 6 h is **not** a guarantee of financial shutdown at exactly 6 h. Watchdog stays in dry-run until a specific authorization; an authenticated act-mode validation with minimal scope is required before C1 | doc 11 §2, doc 06, G-11 |
| Q-18 | Version-only pins | **Temporarily accepted** for offline development; recorded as security debt (SD-01). Before G-07 or any authenticated workflow, whichever comes first: hash pins or equivalent verifiable integrity, transitive dependency review, supply-chain validation, reproducible builds, new vulnerability scan. Never permanent | doc 15 SD-01, doc 04 0.3-08 |
| Q-10 | Project separation | **Approved: permanent control project + temporary campaign project.** Control holds the independent safety, watchdog, lease, audit and shutdown mechanisms; deploy and run identities must have no permission to modify, delete or disable them; the isolation must be validated, especially without an organization | ADR 0003, ADR 0010, doc 07, `infra/iam/policy.json` |

Also required by the brief (not a question): security baseline §3 (WIF + OIDC, no SA keys, no
HMAC keys, numeric owner/repository IDs, `main` only for infrastructure, one SA per
responsibility, negative tests), spikes §4, cleanup/lease/watchdog §5, equivalence classes §6,
performance method §7, FinOps §8, multi-agent rules §9, CI §11, article evidence §12.

## 4. Decisions still open (need the owner)

None from the discovery and v0.2.0 rounds (Q-01…Q-18 resolved). New questions are added here as
they arise; see the latest closing report.
