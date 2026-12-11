# Project status

Status: updated 2026-12-11T13:05-03:00 (v0.2.0 offline complete, branch `v0.2.0-offline`, local
commits only). **GCP v0.1.0 approved conditionally by the owner; v0.2.0 (offline) done under A-03,
awaiting review.** Nothing deployed; no GCP project created by this repository; no authenticated
GCP call; **GCP spend USD 0.00**; no remote repository; no push.

- Decisions recorded (docs/05-approvals.md §3): baseline v3.10.0 `659ffa0` (Q-01); region
  us-central1 (Q-02); **no organization** (Q-03); serverless hybrid architecture, conditional on
  spikes (Q-04); reuse of cloud-neutral AWS code with provenance (Q-05); USD 50 cumulative budget
  with six lines (Q-07); C1 target 3.00 + emergency 2.00 (Q-08); two projects (Q-10).
- v0.2.0 delivered offline (doc 04, evidence in docs/evidence/v0.2.0): Terraform roots and modules
  with mock-provider tests and mutations; IAM policy model and checker; WIF condition generator
  and evaluator; lease on GCS preconditions; cleanup plan/execute/verify; watchdog dry-run;
  sanitizer; FinOps revision and spend ledger; offline CI and inactive workflow templates.
- Open decisions: Q-06, Q-09, Q-11 … Q-18 (docs/05-approvals.md §4).
- Mandatory spikes S-01..S-03: doc 19 (offline parts in v0.3.0; GCP parts need gates).
- Next: owner review of `v0.2.0-offline` (Q-15); then v0.3.0 offline, or G-00 remainder (remote).
