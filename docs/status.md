# Project status

Status: updated 2026-12-11T18:10-03:00. **v0.2.0 published (tag, release). v0.3.0 offline in
progress on draft PR #1.** **One authenticated activity so far: the G-08 lease spike (A-08),
2026-12-11, in a temporary project now deleted (doc 24 §10).** No other GCP resource exists or
existed. **GCP spend: pending reconciliation** (billing delay; estimate in the cents, envelope USD
1.67 authorized); nothing else spent. No claim of real cloud validation beyond the spike's scope.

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
- Fifth brief (A-08): G-08 spike run (35 case results; ADR 0013 recommendation: Firestore with
  controls, for the owner's decision); genesis race fixed; 1 h deferral priced (4h30 triple fault
  5.25 > 5.00); only a cleanup lease defers the cap; `pdr-step` cut-off (exit 5) and step claims
  (exit 4); 0.3-06 partial offline (7 images, SBOMs, scans); S-01 token-expiry evaluation.
- Open for the owner: ADR 0013 decision (doc 24 §10, ADR 0013), C1 4h30 candidate (doc 06), SD-02
  (doc 25), G-08 cost reconciliation, any further GCP authorization (none in force).
