# 06. Cost model (preliminary)

Status: **estimate**, not measured, not billed. GCP spend so far: **USD 0.00**.

- Prices: [`cost/prices.us-central1.json`](../cost/prices.us-central1.json), gross on-demand list
  prices read from the official pages on 2026-12-11 (text snapshots and SHA-256 in
  [evidence/v0.1.0/price-snapshots](evidence/v0.1.0/price-snapshots/)). Every price used is
  `confirmed-official-page` (a unit test enforces it).
- Model: [`cost/cost-model.json`](../cost/cost-model.json); result: [`cost/estimate.json`](../cost/estimate.json).
- Reproduce: `python3 tools/cost/estimate.py --json cost/estimate.json`; what-if:
  `--set c1_smoke.window_h=5`. Exit code 1 if a scenario exceeds its allocation.
- Contingency 30% on every scenario. **No free tier, credits or discounts assumed**; they appear
  only at reconciliation, separately (gross, credits, discounts, free tier, billed).
- Taxes and currency conversion excluded and shown separately.

## Results (2026-12-11)

Revised in v0.2.0 (FinOps, backlog 0.2-07). Every figure is an **estimate** (USD, gross list price).

| Scenario | Class | Subtotal | Total (+30%) | Allocation |
|---|---|---:|---:|---:|
| Bootstrap / idle control plane, 30 days | permanent | 1.25 | **1.62** | — |
| **C1** smoke (3.5 h infrastructure window) | temporary | 1.88 | **2.44** | 3.00 (margin 0.56) |
| Failure: C1 left until watchdog rule 1 acts (+3 h) | residual | 1.37 | 1.78 | — |
| Failure, forged registry: until the 6 h age cap acts (+3.5 h) | residual | 1.60 | 2.08 | — |
| Billing delay: C1 running 24 h more, no watchdog | residual | 10.96 | 14.24 | — |
| Forgotten C1 resources for 30 days, no watchdog | forgotten | 328.72 | 427.34 | — |
| One hour with everything running at 1x | temporary | 0.83 | 1.08 | — |
| One day at 1x (databases and API 24 h, 2 h of pipeline) | temporary | 12.43 | 16.16 | — |
| Idle day (deployed 24 h, no pipeline, no requests) | idle | 11.08 | 14.40 | — |
| Duty cycle: 30 days × 4 h deployed (2 h pipeline per day) | temporary | 87.87 | 114.23 | — |
| 30-day projection at 1x continuous, plus control plane | temporary + permanent | 373.51 | 485.56 | — |

Per-category (compute, database, storage, observability, security, orchestration, network) and
per-class breakdowns are in `cost/estimate.json` (`by_category`, `by_class`) for every scenario;
tests check that both add up to the subtotal.

### Why one hour costs 1.08 and one day 16.16, not 24 × 1.08 = 25.92

The hour scenario has **everything** running for the whole hour, including the pipeline jobs
(4 vCPU, 16 GiB). The day scenario runs the databases and the API all 24 hours but the pipeline
only 2 hours, which is what a day of 1x operation looks like (refreshes, not a continuous batch).
Decomposition (subtotals, before contingency; `summary.hour_vs_day` in `cost/estimate.json`,
asserted by `tests/test_estimate.py`):

| Part | Per hour | Hours in the day | Day subtotal |
|---|---:|---:|---:|
| Always on: two Cloud SQL instances and disks, the API instance | 0.4566 | 24 | 10.96 |
| Pipeline jobs | 0.3744 | 2 | 0.75 |
| Per-day items: logs 1 GiB, lakehouse storage, secrets, Workflows steps | — | — | 0.72 |
| **Day subtotal** | | | **12.43** |
| Contingency 30% | | | 3.73 |
| **Day total** | | | **16.16** |

Equivalently, 24 × 0.831 = 19.94, minus the 22 hours without pipeline (22 × 0.3744 = 8.24), plus
0.72 of per-day items = 12.43. The idle day (14.40) shows that most of a day's cost is the
always-on part: Cloud SQL and an instance-billed API bill whether or not they work.

### C1 envelopes (Q-08: target 3.00, limit 5.00)

| Path | Estimate | Within |
|---|---:|---|
| Planned C1 | 2.44 | target (3.00) |
| C1 + failure caught by watchdog rule 1 (TTL + 2 h grace + 1 h interval) | 4.22 | limit (5.00) |
| C1 + forged registry, caught by rule 2 at the 6 h cap | 4.52 | limit (5.00) |
| C1 + failure with budget alerts only (24 h notification delay [H]) | 16.69 | **no** |

The last row is why budget alerts are not a control for C1 and the watchdog must be validated in
act mode (G-11) before C1 (ADR 0012). With an 8 h cap the forged-registry row would be about 5.71,
over the limit, which is why the cap default is now 6 h (doc 11 §2, Q-17).

### Control-plane line (Q-13)

The permanent control plane is estimated at USD 1.62 per 30 days, so its USD 3.00 line covers
about **1.85 months** (`summary.control_plane_months_in_line`). Q-13 stays open.

### Credits and the spend ledger

`cost/ledger.json` is the cumulative, **measured** ledger: one entry per reconciled campaign, spend
per budget line, incidents, and the credit fields the brief requires, reported separately: gross
cost, credit-eligible cost, credits consumed, net cost, projection without credits. Today it holds
no entries and USD 0.00 everywhere (nothing created, nothing spent). Tests keep its lines equal to
the budget lines and each line within its limit; the estimator refuses a model whose lines do not
sum to the cumulative 50.00, whose C1 target plus margin differs from 5.00, or whose reserve is
marked authorized.

### Assumptions that matter

- **C1:** two Cloud SQL Enterprise instances 1 vCPU / 3.75 GiB, 10 GiB SSD each, for 3.5 h;
  pipeline jobs 4 vCPU / 16 GiB (upstream's runner shape) for 1.5 h in total; API stack 4 vCPU /
  8 GiB for 1 h; 0.3 GiB logs (exclusion filters required); 6 GiB of images, one week attributed to
  C1; 0.5 GiB internet egress. The C1 job durations are **hypotheses**: the 1x pipeline duration on
  Cloud Run is unknown until measured.
- **Sensitivities (with contingency):** every extra hour of the C1 window adds about USD 0.18
  (two instances and their disks); every extra hour of the API stack about 0.41; of pipeline jobs
  about 0.49. A 5-hour window with 2 h of pipeline and 1.5 h of API gives USD 3.17 (computed with
  `--set`): **over the allocation**. The controller
  must therefore enforce the window (TTL 3.5 h, cost meter), not just estimate it.
- **Bootstrap / idle:** Artifact Registry dominates (USD 0.59/month for 6 GiB); the hourly watchdog
  about 0.41/month; Cloud Scheduler 0.10/month. Over a six-month project: about USD 10 [E].
- **Failure scenario:** with an hourly watchdog and a 3.5 h TTL, the worst realistic overrun adds
  about USD 1.8, so **C1 plus one failure could reach about USD 4.2**: over the 3.00 target, within
  the 5.00 limit that Q-08 approved for exactly this (target 3.00 + emergency margin 2.00).
- **Forgotten resources** (USD ~427 in 30 days) is why C1 cannot start before the watchdog is
  validated in act mode and budgets alert at USD 1, 2 and 3.
- **30-day projection:** continuous operation is not planned; listed only to show the scale.

## Overall budget (USD 50 cumulative, approved as planning figures, Q-07)

| Line | Limit (USD) |
|---|---:|
| Bootstrap and control plane | 3.00 |
| C1 — initial validation (target 3.00 + emergency margin 2.00, Q-08) | 5.00 |
| Technical spikes and equivalence | 7.00 |
| Performance and scalability | 15.00 |
| Failures, recovery and cleanup | 10.00 |
| Reserve (**not authorized**) | 10.00 |
| **Total (cumulative for the whole GCP experiment)** | **50.00** |

The limit is cumulative, not per campaign and not per day. Each real campaign needs its own
authorization. Spend to date: **USD 0.00** (no GCP action). Any line overrun is an incident
(ADR 0012).

## Not yet priced

us-east1 (selector not extracted); Compute Engine E2 (G-A control); Artifact Analysis scanning (the
design scans offline with Grype); Cloud SQL public IPv4 (not used); Cloud Healthcare API (not used).
