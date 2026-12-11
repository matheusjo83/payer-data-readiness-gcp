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
|---|---|---|---:|---:|
| Bootstrap / idle control plane, 30 days | permanent | 1.25 | **1.62** | — |
| **C1** smoke (3.5 h infrastructure window) | temporary | 1.88 | **2.44** | 3.00 (margin 0.56) |
| Failure caught by watchdog rule 1 (+3.5 h) | residual | 1.60 | 2.08 | — |
| Forged registry, 6 h age cap (+4.0 h) | residual | 1.83 | 2.37 | — |
| Simultaneous failures, 6 h cap, one failed invocation (+5.0 h) | residual | 2.28 | 2.97 | — |
| Forged registry, 5 h C1 cap (+3.0 h) | residual | 1.37 | 1.78 | — |
| Simultaneous failures, 5 h C1 cap (+4.0 h) | residual | 1.83 | 2.37 | — |
| Partial provisioning: databases only, removed within 1.5 h | residual | 0.21 | 0.27 | — |
| Soft-deleted lakehouse objects kept 7 days | residual | 0.02 | 0.03 | — |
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

### Shutdown timing (revised after Q-17)

The hours a failed C1 keeps billing are derived, not typed: each failure scenario carries a
`derivation` that the estimator re-evaluates (a mismatch is a model error). Hypotheses [H], none
measured: Cloud Scheduler interval 1 h; scheduling and start delay 0.25 h; asynchronous deletion
(Cloud SQL and Cloud Run return long-running operations and bill until done) 0.25 h; one failed
or retried invocation costs one more interval; the soft-delete retention keeps deleted objects for
7 days. A 6 h cap therefore does **not** mean billing stops at 6 h: on the forged-registry path it
stops about 7.5 h after creation, or 8.5 h with one failed invocation.

### C1 envelopes (Q-08: target 3.00, limit 5.00) — estimates, not guaranteed limits

| Path | Estimate | Within |
|---|---:|---|
| Planned C1 | 2.44 | target |
| + failure caught by rule 1 | 4.52 | limit |
| + forged registry, 6 h global cap | 4.82 | limit (margin 0.18) |
| + simultaneous failures (forged registry, deleted lease, one failed invocation) and soft-delete residue, 6 h cap | **5.44** | **no** |
| + forged registry, 5 h cap | 4.22 | limit |
| + simultaneous failures and residue, 5 h cap | 4.85 | limit |
| Partial provisioning, then a full run | 2.72 | target |
| + failure with budget alerts only (24 h delay) | 16.69 | **no** |

**Finding.** The approved 6 h global cap does not keep C1 within its limit when failures combine;
a 5 h cap does, with a thin margin (0.15). Recommendation (decision at G-13): the owner sets
`watchdog_hard_max_age_h = 5` in the guardrails root for the C1 period and restores 6 h after.
A per-campaign cap selected by labels is **not** proposed: labels are writable by the deploy
identity, which could relabel to obtain a longer cap.

### Stress beyond the 30% contingency (shown separately)

The C1 durations are hypotheses until the local benchmark (0.5-03). With pipeline, API and window
durations doubled (`pipeline_h` 3, `api_h` 2, `window_h` 5) the planned C1 is **3.86**: over the
3.00 target, within the 5.00 limit, and it would leave only 1.14 for failures. The controller's TTL
and cost meter (0.4-01) must enforce the window; the estimate alone does not.

### Control-plane line (Q-13)

The permanent control plane is estimated at USD 1.62 per 30 days, so its approved USD 3.00 line
(Q-13) covers about **1.85 months** (`summary.control_plane_months_in_line`). It is therefore
created only at G-04, kept only while campaigns need it, and removed by the definitive shutdown
procedure (0.8-08); its cumulative cost is tracked in the ledger (0.8-06). No automatic renewal of
the budget is assumed.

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

## C1 cap study: 4 h, 4.5 h, 5 h, 6 h (third brief §2, A-06)

Produced by `tools/cost/estimate.py` (`summary.c1_cap_study`, inputs in `cost-model.json`
`cap_study`). Every duration is a hypothesis [H]; every figure is an **estimate with 30 %
contingency, not a financial guarantee**. Hours count from the deployment's creation.

Timing hypotheses (same for every cap): provisioning 0.5 h; Scheduler every 1 h; invocation delay
up to 0.25 h; discovery (inventory) 0.05 h; watchdog reaction = interval + delay + discovery =
1.30 h; cleanup execution ≤ 480 s ≈ 0.13 h (3 batches of 10; more resources wait for the next run,
+1 h); asynchronous deletion 0.25 h (resources bill until done); verification 0.05 h; retries: the
simultaneous-failure path adds one missed invocation (+1 h). A forged registry and an absent or
tampered lease take the same path (rule 1 never fires; rule 2 does). Residue: soft-deleted data
7 days. Billing *reporting* delay adds no cost but delays its visibility (doc 06 billing delay).

The five deadlines (single failure → simultaneous failures):

| Cap | T1 stop new activities | T2 cleanup starts | T3 cleanup done | T5 costs cease | T4 absence verified |
|---|---|---|---|---|---|
| 4 h | 3.5 | 5.30 → 6.30 | 5.43 → 6.43 | 5.68 → 6.68 | 5.73 → 6.73 |
| 4.5 h | 4.0 | 5.80 → 6.80 | 5.93 → 6.93 | 6.18 → 7.18 | 6.23 → 7.23 |
| 5 h | 4.5 | 6.30 → 7.30 | 6.43 → 7.43 | 6.68 → 7.68 | 6.73 → 7.73 |
| 6 h | 5.5 | 7.30 → 8.30 | 7.43 → 8.43 | 7.68 → 8.68 | 7.73 → 8.73 |

T1 = cap − 0.5 h reserved for the campaign's own cleanup (the workflow's timeout must enforce it).

| Cap | Useful window after provisioning | Planned 3.5 h window fits | Doubled durations (5 h) fit | Forged registry / lease (USD, margin to 5.00) | Simultaneous failures (USD, margin) |
|---|---|---|---|---|---|
| 4 h | 3.0 h | yes, **no slack** | no | 3.74 (1.26) | 4.36 (0.64) |
| 4.5 h | 3.5 h | yes, 0.5 h slack | no | 4.03 (0.97) | 4.66 (0.34) |
| 5 h | 4.0 h | yes, 1.0 h slack | no | 4.33 (0.67) | 4.95 (**0.05**) |
| 6 h | 5.0 h | yes | yes | 4.92 (0.08) | **5.55 (over by 0.55)** |

**Findings.**

1. With discovery and cleanup execution made explicit, the 5 h simultaneous-failure envelope is
   **4.95**, not 4.85 (the earlier envelope folded those minutes into the start delay): margin
   USD 0.05, effectively none.
2. **4.5 h** keeps 0.5 h of slack over the planned 3.5 h window and USD 0.34 of margin on the
   worst modelled path. **4 h** leaves no slack: any provisioning or step delay makes the cap cut
   a healthy C1 (a wasted campaign costs about 2.44 again).
3. No cap below 6 h fits the doubled-duration stress case; if the local benchmark (0.5-03) shows
   longer steps, the C1 scope must shrink, not the cap grow.
4. A needed cleanup is never stopped because a figure is reached (Q-08 note); the cap triggers
   cleanup, it does not bound spend.

**Proposal for the owner (not applied):** C1 cap **4.5 h**, conditional on the local benchmark
confirming the 3.5 h window with ≥ 0.5 h slack. Until decided, the approved configuration stays
C1 ≤ 5 h (`infra/terraform/profiles/guardrails/c1.tfvars`), global default 6 h.

## Fifth-brief review (A-08 §4): watchdog deferral and the six deadlines

**Was the 1 h deferral in 4.66 / 4.95?** No. The A-06/A-07 envelopes (4.66 at 4h30, 4.95 at 5 h)
assumed the watchdog acts at the cap; a held lease deferring the cap by `LEASE_DEFERRAL_H` = 1 was
not costed. Recalculated (`cost-model.json` `cap_study.lease_deferral_h`, `estimate.py`;
estimates, 30 % contingency, margin to 5.00):

| Cap | Simultaneous failures (before) | Held lease deferred | Held lease deferred + simultaneous failures |
|---|---|---|---|
| 4 h | 4.36 (0.64) | 4.33 (0.67) | 4.95 (0.05) |
| 4.5 h | 4.66 (0.34) | 4.63 (0.37) | **5.25 (over by 0.25)** |
| 5 h | 4.95 (0.05) | 4.92 (0.08) | **5.55 (over by 0.55)** |
| 6 h | 5.55 (over) | 5.52 (over) | 6.14 (over) |

**Fix applied in code (offline, tested):** only a **cleanup** lease defers the cap
(`watchdog.DEFERRING_KINDS = ("cleanup",)`): a campaign's own lease, renewed by a live or hung
campaign, never extends its cap (`test_a_campaign_lease_never_defers_its_own_cap`). With that rule
the deferral applies only when a cleanup is already running, whose own job is to stop the costs;
the "held lease deferred" columns become the bound for a cleanup that hangs while holding its lease.
The simultaneous-failure + hung-cleanup combination at 4h30 (5.25) still exceeds 5.00: recorded as
a residual, not hidden; it needs three faults at once (missed watchdog run, failed first cleanup,
cleanup holding its lease until expiry).

**The six deadlines** (hours from creation, single failure; 4h30 candidate in brackets):

| # | Deadline | Who enforces it | 4h30 |
|---|---|---|---|
| D1 | stop new activities (T1 = cap − 0.5 h) | `pdr-step` `PDR_STOP_NEW_AFTER` (exit 5, lease or not) and the workflow | 4.0 |
| D2 | campaign cap (the workflow's own timeout; own cleanup starts) | Workflows timeout; campaign cleanup | 4.5 |
| D3 | watchdog cleanup starts (cap + reaction 1.3 h; + 1 h with a deferring cleanup lease) | watchdog | 5.80 (6.80) |
| D4 | cleanup done (execution ≤ 0.13 h) | cleanup job | 5.93 |
| D5 | costs cease (asynchronous deletion 0.25 h) | GCP | 6.18 |
| D6 | absence verified (inventory 0.05 h) | watchdog verification | 6.23 |

Billing visibility is a seventh time, not a deadline: billed cost appears with a delay (hours to a
day) and is reconciled afterwards (ledger `pending`).

**4h30 status:** still a **candidate**, not approved. Financially viable on every single-fault path
(≤ 4.66); over 5.00 on the triple-fault path above; operationally the planned window uses the whole
useful window (no slack, doc 06 §C1 cap candidate). Decision stays with the owner; approved
configuration unchanged (C1 ≤ 5 h, global default 6 h).

## Sixth-brief review (A-09 §7): 4h30 mitigations and exposure scenarios

4h30 stays a **candidate**. Approved: C1 ≤ 5 h; global default 6 h; C1 target 3.00 / planned
2.00 / limit 5.00. Labels: **demonstrated** (a test or measurement in this repository),
**estimated** (`estimate.py`, 30 % contingency, list prices), **pending** (needs GCP).

### Mitigations

| Mitigation | What it does | Label |
|---|---|---|
| Stop new activities at T1 = cap − 0.5 h | `pdr-step` refuses any step after T1, with or without the lease; an unreadable cut-off also refuses | demonstrated (`test_no_step_starts_after_the_stop_new_activities_deadline`) |
| The block never stops recovery or cleanup | only `runtime/pdr_step` reads the cut-off; cleanup completes with an expired cut-off in its environment | demonstrated (`StopNewDoesNotBlockCleanup`, A-09) |
| A campaign's own lease never defers its cap | only a cleanup lease defers the watchdog, by at most 1 h | demonstrated (`test_a_campaign_lease_never_defers_its_own_cap`) |
| Expensive resources deleted first | watchdog priority order | demonstrated (watchdog tests) |
| Cleanup is never interrupted by a budget figure | cleanup runs until the inventory is empty; the cap triggers cleanup, it does not bound spend | demonstrated in S-01 (cleanup started at T0+47 min with no budget condition) |
| Pre-staged artifacts, Cloud SQL first, components stopped after their last consumer | shorter billable window | estimated (design) |
| Real C1 durations on GCP | the 3.5 h window | **pending** (C1 not authorized) |

### Exposure scenarios at the 4h30 cap

| Scenario | USD | Margin to 5.00 | Label |
|---|---:|---:|---|
| nominal (3.5 h window) | 2.44 | 2.56 | estimated |
| +25 % duration | 2.89 | 2.11 | estimated; the cap cuts the campaign before it ends (no slack) |
| +50 % | 3.33 | 1.67 | estimated; cut by the cap |
| +100 % | 4.22 | 0.78 | estimated; cut by the cap |
| forged registry | 4.03 | 0.97 | estimated; cap and age rule demonstrated offline |
| simultaneous failures | 4.66 | 0.34 | estimated |
| held cleanup lease deferred 1 h | 4.63 | 0.37 | estimated; deferral rule demonstrated |
| triple fault (simultaneous failures + hung cleanup lease) | **5.25** | **−0.25** | estimated; residual, recorded |
| cleanup extension (cleanup only, no new work) | inside D3–D6 (6.23 h) | — | deadlines demonstrated offline; S-01 applied the same rule (T0+150 min cleanup-only extension, unused) |
| billing delay | not a cost; reconciliation ≥ 24 h | — | demonstrated in G-08/S-01 (ledger pending) |

**Conclusion.** 4h30 is financially viable on every single-fault path, and over the limit only on
the triple-fault path. Operationally it has no slack until real GCP durations exist. The
recommendation is unchanged: decide after the C1 durations are measured. Until then the approved
5 h stands.

## C1 cap candidate 4h30 and extended durations (fourth brief §2, A-07)

Profiles: `profiles/guardrails/c1.tfvars` (approved, `c1 = 5`) stays; the candidate
`profiles/guardrails/c1-candidate-4h30.tfvars` (`c1 = 4.5`) is separate and tested in CI (guardrails
tests run with every profile). The global default stays 6 h.

### Duration sensitivity (estimates; `stress` in `cost/cost-model.json`)

| C1 duration (window, pipeline, API hours scaled together) | USD with 30 % contingency | Against target 3.00 / limit 5.00 | Fits the 4h30 useful window (3.5 h)? |
|---|---:|---|---|
| +0 % (planned: 3.5 h window) | 2.44 | within target | exactly: **no margin** |
| +25 % (4.375 h) | 2.89 | within target | **no**: the cap ends the campaign first |
| +50 % (5.25 h) | 3.33 | within limit | no |
| +100 % (7 h) | 4.22 | within limit | no |

Failure scenarios beyond the duration (from the cap study and C1 envelopes, 4h30 cap):
forged registry 4.03; simultaneous failures 4.66 (margin 0.34 to the 5.00 limit); a missed
watchdog run (Scheduler delay or invocation failure) adds one interval of everything (cap study
`costs-cease` 7.18 h); asynchronous deletes and residues: `residual_soft_delete_7d` 0.03;
temporary API unavailability is a missed run for the watchdog and a `needs_reconciliation` stop
for the pipeline (doc 10 §2.1), costed as the missed-run path; billing delay without the watchdog
(16.69) stays the scenario the watchdog exists for. No needed cleanup is stopped for cost.

**Operational viability of 4h30** (estimate + local measurement, not a GCP duration): the
financial margin is real (simultaneous failures 4.66 < 5.00), but the planned window consumes the
whole useful window; any overrun is cut by the cap, so C1 under 4h30 depends on the time
reductions below. The local benchmark (next section) measures the step durations of this
machine; provisioning (Cloud SQL ≈ minutes [H]), managed-API latency and image pulls are not in it.

### Reduction alternatives that keep functional equivalence (no test removed)

| Alternative | Effect | Status |
|---|---|---|
| Pre-stage artifacts (images in Artifact Registry, Synthea jar and code-system releases in GCS) before the clock starts | removes downloads from the window (locally the jar alone took 29 s, the Python environment 35 s) | design; costed as storage |
| Provision Cloud SQL first, start the pipeline as soon as the legacy DB is ready; API stack only before publish | billable API hours shrink to publish + checks | design (Workflows order) |
| Local pre-validation (offline CI, the local benchmark) before any GCP minute | no debugging on the clock | in place |
| Stop components when their last consumer ends (API after the checks, catalog DB after dbt + reconcile) | Cloud SQL catalog hours drop | design; needs the controller to call destroy per component [H] |
| Expensive resources first in the destroy order (already the watchdog priority) | cost stops earliest where it is largest | in place (watchdog) |
| Split the campaign (C1a: data path; C1b: API path), each under its own cap | each window shorter; total cost slightly higher (two provisioning rounds) | option for the owner; not chosen |

### C1 local benchmark (fourth brief §2.1) — **local measurement, not a GCP duration**

`tools/bench/c1_local.py`, 3 runs on 2026-12-11, one developer machine (20 CPUs, 15 GiB, WSL2),
upstream `659ffa0`, evidence `docs/evidence/v0.3.0/c1-local-benchmark.json`. Pipeline and check
steps ran **unchanged** through `pdr-step` and the docker shim (0.3-03). Pre-staged and measured
once, outside the runs: Python environment 34.7 s, Synthea jar download 29.2 s, image builds.
Every run ended with no container or volume of its project left; the other `payer-*` containers on
the machine were identical before and after.

| Phase | Runs (s) | Median (s) | Max (s) |
|---|---|---:|---:|
| Component startup: databases (`make up`, healthy) | 8.0 / 7.9 / 8.3 | 8.0 | 8.3 |
| Initial load (`seed`, `pbm`, `synthea`, `ingest` snapshot) | 53.0 / 54.8 / 54.4 | 54.4 | 54.8 |
| CDC (upstream's fixed 60 s change simulation + `cdc_legacy.py sync`) | 61.8 / 65.1 / 60.2 | 61.8 | 65.1 |
| Pipelines: `dbt build` (models and data tests) | 31.6 / 30.6 / 32.3 | 31.6 | 32.3 |
| Data validation (`cdc-reconcile`) | 1.5 / 1.5 / 1.6 | 1.5 | 1.6 |
| Component startup: API stack (`fhir-up`) | 10.0 / 9.8 / 10.3 | 10.0 | 10.3 |
| Service availability (both FHIR endpoints and SMART discovery answer 200) | 41.5 / 39.2 / 45.6 | 41.5 | 45.6 |
| Pipelines: `fhir-publish` (clients + publish to both servers) | 127.5 / 124.9 / 145.6 | 127.5 | 145.6 |
| API validation (`fhir-api-check` + `fhir-provider-api-check`) | 425.3 / 418.3 / 410.3 | 418.3 | 425.3 |
| Evidence collection (checksums of the reports) | 0.0 / 0.0 / 0.0 | 0.0 | 0.0 |
| Shutdown (stop) | 7.7 / 7.5 / 7.3 | 7.5 | 7.7 |
| Cleanup (`down -v`, data removed, residue checked) | 1.1 / 1.0 / 1.2 | 1.1 | 1.2 |
| **Total** | 768.9 / 760.7 / 777.0 | **768.9 (12.8 min)** | 777.0 |

Largest steps: `fhir-provider-api-check` (median 371 s, includes the gateway kill/start through
the shim) and `fhir-publish` (127 s). Report files differ byte-wise between runs (they carry
timestamps); their content was not compared here (equivalence is a different procedure, doc 08).

What this does **not** measure, kept separate (all [H] until G-13): Cloud SQL provisioning and
readiness (minutes per instance), Cloud Run job and service cold starts and image pulls,
managed-API latency and asynchronous deletes, Workflows step overheads, export to GCS, Terraform
apply/destroy times, the operational margin, and the financial margin (cap study above). The
local total (≈ 13 min) is far below the 3.5 h planned window; that window is dominated by
provisioning and teardown hypotheses, which only C1 can measure.
