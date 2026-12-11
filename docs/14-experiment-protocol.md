# 14. Experiment protocol and C1 definition (draft)

Status: **draft**; C1 is not authorized (gate G-13).

## C1 scope (operational target USD 3.00, emergency margin USD 2.00, planned limit USD 5.00 — Q-08)

In: OIDC exchange for each environment used; Terraform plan/apply/destroy of the campaign root;
Cloud SQL ×2 with `cloudsql.logical_decoding`, wal2json slot creation, recorded versions; one 1x
pipeline path (`seed`, `pbm`, `synthea` from pre-staged jar, `ingest`, `dbt`, `fhir-publish`); API
stack start and `fhir-api-check` (Patient Access) plus one Provider Access check; one failure check;
evidence export and outside-GCP checksum verification; destroy, sweep, residual audit; lease
acquire/release; cost meter; reconciliation after 48 h.

Out: 10×/30×, k6 load, full failure matrix, sidecar control G-A, repetitions.

## Entry checklist (all required)

- [ ] Gates G-01…G-12 passed as applicable; C1 authorization recorded (G-13)
- [ ] Guardrails validated by level-A negative tests (403s recorded)
- [ ] Cleanup tested offline in all modes; watchdog validated in act mode against a disposable resource
- [ ] Emergency procedure written and rehearsed in dry-run
- [ ] Budgets at USD 1, 2, 3 and 5 active (alerts only, not blocks); TTL 3.5 h; cost meter stop at 2.80
- [ ] Minimal real cleanup validation done (backlog 0.7-07)
- [ ] Estimate re-run with local timing priors ≤ 3.00 with ≥ 0.25 margin
- [ ] Inputs staged with SHA-256; images published by digest
- [ ] HANDOFF names the operator, the window and the stop conditions

## Stop conditions

Cost meter ≥ 2.80; TTL reached; any IAM refusal not predicted by the matrix; lease lost; audit
cannot list a service. Stopping always proceeds to export → destroy → audit. Export, destroy,
cleanup and audit may use the emergency margin (USD 2.00); a needed cleanup is never stopped for
cost. Any spend above USD 3.00 is reported; above USD 5.00 it is an incident (ADR 0012).

## Performance method (brief §7, for later campaigns)

Progressive campaigns, each priced and authorized separately (line USD 15.00): provisioning time,
start-up and cold start, pipeline step durations, throughput, latency p50/p95/p99, CPU, memory,
storage, read/write operations, CDC performance, FHIR API performance, concurrency, scalability,
error rate, recovery time, cleanup time. Results are labelled measured or projected; 1x results
are never extrapolated linearly to 10x/30x without stated hypotheses, limits and evidence.
Hardware, configuration, managed-service and execution-condition differences between clouds are
recorded with every result. n ≥ 3 per scenario when the budget allows; medians with min–max.
