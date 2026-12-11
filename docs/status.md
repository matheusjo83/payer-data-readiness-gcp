# Project status

Status: updated 2026-12-11T13:45-03:00. **v0.2.0 integrated into `main`, published on GitHub
(public repository, tag and technical release, offline CI green; G-00 complete). v0.3.0 offline in
progress on a local branch.** Nothing deployed; no GCP project created by this repository; no
authenticated GCP call; **GCP spend USD 0.00**. No claim of real cloud validation.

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
- v0.3.0 offline: 0.3-08 (hash locks; advisories in Checkov's dependencies recorded as SD-02),
  0.3-09 (doc 21), 0.3-10 (Firestore lease store, 30 tests), 0.3-11 (doc 22), 0.3-12 (effort
  format test) done. Next: 0.3-01…0.3-07.
