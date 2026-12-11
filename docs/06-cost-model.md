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

| Scenario | Subtotal | Total (+30%) | Allocation |
|---|---:|---:|---:|
| Bootstrap / idle control plane, 30 days | 1.25 | **1.62** | — |
| **C1** smoke (3.5 h infrastructure window) | 1.88 | **2.44** | 3.00 (margin 0.56) |
| One hour with everything running at 1x | 0.83 | 1.08 | — |
| One day at 1x (databases and API 24 h, 2 h of pipeline) | 12.43 | 16.16 | — |
| 30-day projection at 1x continuous | 373.51 | 485.56 | — |
| Failure: C1 left 3 h more until the watchdog acts | 1.37 | 1.78 | — |
| Forgotten C1 resources for 30 days, no watchdog | 328.72 | 427.34 | — |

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
  about USD 1.8, so **C1 plus one failure could reach about USD 4.2**, over 3.00. This is stated, not
  hidden: options are a 30-minute watchdog interval during campaigns (+USD 0.01), a shorter TTL, or
  approving a C1 ceiling of USD 3 for the planned path with the failure path charged to the reserve
  (decision Q-08).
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
