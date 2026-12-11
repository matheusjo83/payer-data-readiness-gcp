# 13. Methodology for the future article (evidence collection)

Status: accepted method (brief §12), 2026-12-11. Purpose: document the effort to implement Payer Data Readiness on AWS, GCP
and Azure **individually**. No rankings, recommendations or competitive conclusions.

## 1. Principles

- Each platform is described against upstream, not against another platform.
- Transfer of knowledge is a variable, not noise: the GCP effort starts **after** seven AWS
  releases by the same owner and agents. GCP is not an independent learning experiment.
- Lines of code, commits or service counts are never used alone as productivity indicators.
- Calendar time ≠ engineering effort. No retroactive estimates of hours without records.

## 2. What is recorded, where, and how

| Measure | Source | Rule |
|---|---|---|
| Start date | WORK_LOG first entry: **2026-12-11** (session started about 11:54 −03:00) | — |
| Human active time | owner's own log entries (start/end), optional | only when the owner records it |
| AI-assisted active time | each agent session's start and end timestamps in WORK_LOG | measured per session; idle gaps not counted |
| Tool execution time | command durations captured by scripts (`time`, CI step times) | measured |
| CI waiting | GitHub API run timings | measured |
| Provisioning / destroy time | controller timestamps per stage | measured |
| Commits, PRs, ADRs, decisions | git and the approvals register | counted with their dates |
| Manual interventions | WORK_LOG entries tagged `manual` | counted |
| Failures found / fixed | WORK_LOG entries tagged `finding` / `fix` with IDs | counted |
| Reused activities | `docs/17-reuse-ledger.md` (source repo, path, commit, adapted or copied) | listed |
| Architecture, infrastructure, versions, regions, digests | ADRs, lock files, plan artifacts, evidence manifest | per release / campaign |
| Performance (p50/p95/p99, throughput, errors, CPU, memory, cold starts) | upstream harness + platform facts | n ≥ 3 per scenario when budget allows; medians with min–max; no significance claims |
| Costs: estimate, observed gross, credits, free tier, billed | doc 06, billing export or console after settlement | kept separately |
| Security: identities, permissions, negative tests, findings | doc 07 tests and evidence | with validation level S/P/M/A/C |
| Reproducibility | commit, tag, digests, dataset seeds and fingerprints, checksums | per campaign |

## 3. Experiment protocol (summary; full protocol written with C1, doc 14)

Stages: local equivalence → cloud smoke (C1) → cloud baseline → controls (G-A sidecar, task
storage if applicable) → optimization (one factor at a time). Each campaign has a unique
`deployment_id`, a written plan with its estimate before it runs, and a report that keeps negative
and inconclusive results.

## 3a. Baseline alignment (Q-01)

GCP pins upstream v3.10.0; AWS runs its C1 on v3.9.0. The definitive comparative campaign
requires the AWS, Azure and GCP implementations aligned to one baseline first. Until then no claim
mixes results from different pins, and no definitive comparative conclusion is written before
equivalent campaigns have run on each cloud.

## 3b. Evidence collected from the start

Architecture diagrams, service inventory, ADRs with justifications, development time (session
timestamps), adaptation effort, reused components (doc 17), cloud-specific components,
equivalence results, performance results, real and estimated costs, limitations, failures found,
recovery strategies, operational complexity, security and governance differences (doc 07 §6),
sanitized raw evidence.

**Methodology evidence from A-08/A-09 (A-09 §15).**

- **Authenticated spikes.** G-08 and S-01 each ran within a fixed 2 h window with independent
  watchers. Both were cleaned up in about 1 minute and are documented as pending cost until
  billing data exists. Durations are in `effort.md`.
- **Measured differences from mocks.** For G-08 the differences are listed in doc 24 §10. For S-01
  (doc 28 §9):
  - Cloud Storage accepts a just-expired token for tens of seconds;
  - expired and invalid tokens get the same 401;
  - impersonated tokens cannot be revoked through the OAuth endpoint;
  - DuckDB leaves multipart uploads when a statement fails;
  - DuckDB's HTTP log contains the bearer token.

  These are findings the offline simulation could not show.
- **Limits.** The latencies measured in G-08 come from one machine, one region and one time window.
  The Firestore/GCS latency ratio (2.49×) is **not** generalized: it describes that spike only.
  S-01 timings (for example the 58 s multipart upload) include local home-network egress and are
  not GCP-internal figures.

## 3c. Effort records (Q-12, approved 2026-12-11)

Kept in [docs/collaboration/effort.md](collaboration/effort.md), one row per session or activity:
human time when known, agent execution time when measurable (session start and end timestamps
from the work log), test and CI durations (measured by the runner), later provisioning time,
adaptation time of reused components, rework, technical blockers and incidents. Every figure is
labelled **measured** or **estimate**; nothing is reconstructed retroactively (a missing value
stays "not recorded"). Reused components (doc 17 §1) and GCP-specific ones are listed separately.
The same fields are proposed to the AWS and Azure projects for comparability; their own records
are not edited from here.

## 3d. Cross-cloud differences to record (owner's second brief §7)

Recorded as they are found, each with its evidence level, never as a verdict:

| Topic | GCP finding so far | Where |
|---|---|---|
| Lease mechanism | GCS generation preconditions; holders can delete (overwrite needs delete); fail-closed reconstruction from noncurrent versions; Firestore evaluated | doc 23, ADR 0013 |
| IAM model | allow-only without an organization; custom roles; object-name prefix conditions [H]; no deny policies | doc 07, ADR 0010 |
| Isolation | two projects (control, campaign) instead of accounts; no organization policies, no VPC Service Controls | ADR 0003, 0010 |
| Compensating controls | hard age cap, prefix conditions, audits; never presented as equivalent to organizational controls | doc 07 §6 |
| Cleanup | unlabelled network kinds; delete preconditions only on some APIs (doc 23 §4); asynchronous operations | doc 11 |
| Billing | budgets alert only, with delay; no automatic billing disable (Q-09); credits reported separately | doc 06, ADR 0012 |
| Adaptation effort and reuse | per-session records; reuse ledger | effort.md, doc 17 |
| Measured results | none yet (no campaign has run) | — |

No statement that one cloud is better than another is made before comparable campaigns ran on
each (same baseline, doc 13 §3a).

## 4. Article structure (for later)

Context and scope; upstream as reference; per-platform architecture and decisions; security and
governance; operational complexity and automation; costs (estimated, observed, billed); performance
observed; failures and recovery; limitations; reproducibility; threats to validity (knowledge
transfer, single operator, AI assistance, hardware variance, live third-party services).
