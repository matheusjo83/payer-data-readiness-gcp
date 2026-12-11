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

## 4. Article structure (for later)

Context and scope; upstream as reference; per-platform architecture and decisions; security and
governance; operational complexity and automation; costs (estimated, observed, billed); performance
observed; failures and recovery; limitations; reproducibility; threats to validity (knowledge
transfer, single operator, AI assistance, hardware variance, live third-party services).
