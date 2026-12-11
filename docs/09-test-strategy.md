# 09. Test strategy

Status: accepted method, revised 2026-12-11 (brief §11); offline levels implemented from v0.2.0.

Offline first. Every result states its level: **static**, **simulation**, **emulator**,
**real GCP**, and whether it is **functional** or **operational** evidence. A Terraform test that
passes is static evidence; it never shows that GCP IAM grants or refuses a call.

| Kind | Tooling | Level | Release |
|---|---|---|---|
| Unit | `unittest` (stdlib), as `tests/test_estimate.py` | static | from v0.1.0 |
| Repository checks | `check_repo.py`: JSON, links, no identifiers or keys | static | v0.1.0 |
| Terraform | `fmt`, `validate`, `terraform test` with mock providers, TFLint, Checkov | static | v0.2.0 |
| IAM policies | assertions on rendered bindings; mutation runs (drop a condition, add a role) must fail a test | static | v0.2.0 |
| Integration | PostgreSQL 16 + wal2json container, non-superuser roles; fake-gcs-server; DuckDB | emulator | v0.3.0 |
| Contract | `pdr-step` exit codes and result files; shim refusals | emulator | v0.3.0 |
| Equivalence | upstream reference + repeat control vs adapted | emulator / real | v0.5.0, v0.8.0 |
| Lifecycle simulation | controller on fakes with injected failures (doc 10 §2) | simulation | v0.4.0 |
| Concurrency / lease | fake GCS honouring `ifGenerationMatch` | simulation | v0.4.0 |
| Cleanup / recovery | plan/execute/verify on fakes; partial failures; ownership divergence | simulation | v0.4.0 |
| Negative security | 403 expected per guardrail row (doc 07 §4) | real (level A) | v0.7.0 |
| Sanitization | GCP identifier patterns in evidence | static | v0.4.0 |
| Load | k6 pinned digest (after the zlib issue is cleared) | real | after C1 |

## Emulators and their gaps

| Service | Local stand-in | Cannot reproduce |
|---|---|---|
| Cloud SQL | PostgreSQL 16 container + wal2json, non-superuser roles | Cloud SQL flag set, managed wal2json build, `cloudsqlsuperuser` limits, restarts on flag change |
| GCS | fake-gcs-server (community) [H: precondition fidelity to verify] | IAM, soft delete, retention, real consistency guarantees |
| Cloud Run Jobs/services | Docker containers with memory limits | in-memory filesystem accounting, cold starts, Direct VPC egress, sidecar startup ordering |
| Workflows | local harness executing the YAML step graph | connector behaviour, quotas |
| Pub/Sub, Firestore | official gcloud emulators (not needed by the design) | — |
| Secret Manager, IAM, WIF, Scheduler, Billing | none | everything: real tests only |
