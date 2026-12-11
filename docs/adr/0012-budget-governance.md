# ADR 0012 — Cumulative budget, campaign limits and incident rule

Status: **accepted** · 2026-12-11 (Q-07, Q-08)

- USD 50.00 is the **cumulative** budget of the whole GCP experiment, never renewable per
  campaign or per day. Planning split: bootstrap and control plane 3.00; C1 5.00; spikes and
  equivalence 7.00; performance and scalability 15.00; failures, recovery and cleanup 10.00;
  reserve 10.00 (not authorized). A split line is a plan, not an authorization: each real campaign
  needs its own.
- C1: operational target 3.00, emergency margin 2.00, planned limit 5.00. The margin is only for
  failure recovery, safe shutdown and cleanup. A needed cleanup is never stopped because the
  target was reached.
- Any overrun of a line is an **incident**: cause, financial impact, resources, prevention.
- Budgets and billing alerts are not instant financial blocks; the preventive controls are
  sizes, timeouts, TTL, cost meter, watchdog and cleanup.
- Estimates are gross list prices with 30% contingency; free tier, credits and discounts are
  never a condition of viability. If credits exist, gross, credit-eligible, credits consumed, net
  and the projection without credits are reported separately.
- `cost/ledger.json` is the cumulative record (measured spend: USD 0.00);
  `tools/cost/estimate.py` refuses a model whose lines do not add up to 50.00 and flags any
  scenario above its line.
