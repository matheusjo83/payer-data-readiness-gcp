# Project status

Status: updated 2026-12-11T15:45-03:00. **v0.2.0 published (tag, release). v0.3.0 offline in
progress on draft PR #1 (A-07).** Nothing deployed; no authenticated GCP call; **GCP spend USD
0.00**. No claim of real cloud validation.

- Decisions recorded (docs/05-approvals.md §3): baseline v3.10.0 `659ffa0` (Q-01); region
  us-central1 (Q-02); **no organization** (Q-03); serverless hybrid architecture, conditional on
  spikes (Q-04); reuse of cloud-neutral AWS code with provenance (Q-05); USD 50 cumulative budget
  with six lines (Q-07); C1 target 3.00 + emergency 2.00 (Q-08); two projects (Q-10).
- v0.2.0 delivered offline (doc 04, evidence in docs/evidence/v0.2.0): Terraform roots and modules
  with mock-provider tests and mutations; IAM policy model and checker; WIF condition generator
  and evaluator; lease on GCS preconditions; cleanup plan/execute/verify; watchdog dry-run;
  sanitizer; FinOps revision and spend ledger; offline CI and inactive workflow templates.
- Decisions Q-01…Q-18 resolved (docs/05-approvals.md §3). Review findings: doc 23 (lease
  deletion, fail-closed fix, ADR 0013 proposed), doc 11 (cleanup ownership rules, watchdog
  batches), doc 06 (shutdown timing; the 6 h cap does not cover combined C1 failures, 5 h
  recommended for C1).
- Mandatory spikes S-01..S-03: doc 19 (offline parts in v0.3.0; GCP parts need gates).
- v0.3.0 offline (doc 04): done 0.3-01, 0.3-03, 0.3-07, 0.3-08…0.3-12; partial 0.3-02 (bearer
  probe), 0.3-04 (slot drill extended), 0.3-05 (failure-check classification); pending 0.3-06.
  Fourth-brief work: genesis marker, fencing token, bounded watchdog deferral, Workflows
  reconciliation without automatic re-run, controller, C1 local benchmark (≈ 13 min locally).
- Open for the owner: C1 4h30 candidate (no duration margin, doc 06), ADR 0013 after G-08, G-08
  request (doc 24 §8, envelope USD 1.67), SD-02 (exposure reduction, doc 25).
