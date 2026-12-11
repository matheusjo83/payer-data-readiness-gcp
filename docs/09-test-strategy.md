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
| Concurrency / lease | fake GCS honouring `ifGenerationMatch` | simulation | **v0.2.0** (moved forward, doc 04) |
| Cleanup / recovery | plan/execute/verify on fakes; partial failures; ownership divergence | simulation | **v0.2.0** |
| Watchdog | decision logic, dry-run, forged registries, false positives | simulation | **v0.2.0** |
| Negative security | 403 expected per guardrail row (doc 07 §4) | real (level A) | v0.7.0 |
| Sanitization | GCP identifier patterns in evidence | static | **v0.2.0** |
| Workflows | parsed policy: offline CI, templates `workflow_dispatch` only, WIF environment pairs, SHA pins | static | v0.2.0 |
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

## 3. v0.2.0 offline inventory (2026-12-11)

All results below are **level S or simulation**; none shows what GCP grants, refuses or bills.

| Suite | Command | Result |
|---|---|---|
| Python unit tests (19 modules) | `python3 -m unittest discover -s tests` | 272 passed, 0 skipped (v0.3.0 offline, fourth brief; 214 at `8ce8b00`, 192 at `a21997d`, 154 at v0.2.0) |
| Terraform fmt / validate (3 roots, 12 modules, no backend) | `tools/terraform/check.sh` | pass |
| `terraform test`, mock providers | same | bootstrap 6, guardrails 6, campaign 10 × 3 profiles: 42 runs pass (190 s for the whole script with mutations) |
| Terraform mutations (8: public SQL IP, backups on, job egress, public ingress, API scale-out, bucket public access, VM external IP, deployment label) | `tools/terraform/check.sh --mutations` | 8 of 8 detected |
| TFLint 0.66.0 + Google ruleset 0.41.0 | same | 0 findings |
| Checkov 3.4.14 | same | 95 passed, 0 failed, 23 skipped (§4) |
| Terraform policy (T1–T8) | `python3 tools/checks/check_terraform.py` | 0 findings |
| IAM model (G1–G10, 39 deny + 18 allow expectations, 29 mutations) | `python3 tools/iam/check_policy.py`, `tests/test_iam_policy.py` | 0 findings |
| WIF condition (14 negative claim sets) | `tests/test_wif.py` | pass |
| Workflow policy | `python3 tools/checks/check_workflows.py` | 0 findings |
| Repository, provenance, licences | `check_repo.py`, `check_provenance.py` | 0 findings |

### Offline versus authenticated

| Property | Offline evidence now | Needs authenticated validation (gate) |
|---|---|---|
| WIF refuses other owner, repository, branch, workflow | condition generator and evaluator (S) | real token exchanges, positive and negative (G-07) |
| Deploy/run identities cannot touch the control mechanisms | IAM simulator over the policy model (S) | Policy Analyzer (M) and real 403s (A, G-08) |
| Custom-role permissions accepted by GCP | none | role creation (G-08) |
| Prefix IAM conditions on buckets honoured | none [H] | real object calls (G-08) |
| Lease mutual exclusion | fake GCS with documented semantics (simulation) | real conditional writes (G-08) |
| Cleanup ownership cross-check and ordering | fake inventory (simulation) | minimal real cleanup test (G-11, backlog 0.7-07) |
| Watchdog decisions | simulation, dry-run | dry-run on GCP, then act (G-11) |
| Terraform produces private, labelled, bounded resources | mock-provider tests (S) | plan (P, G-10), then C1 audit |
| Costs | estimate from price snapshots | reconciliation with billing data (after C1) |

### Mock limitations and skipped checks

- Mock providers invent computed attributes; tests assert only configured values and module
  `posture` outputs built from them. A provider that rejects a value at plan time is not detected.
- `terraform test` cannot reference resources inside modules; each module exposes `posture`.
- The fake GCS store implements the documented precondition semantics; fidelity to the service is
  an assumption until G-08.
- The IAM simulator is allow-only with prefix conditions; it does not model inherited roles,
  service agents' own grants, or permissions that GCP refuses in custom roles.
- `tests/test_check_workflows.py` is skipped when PyYAML is absent (CI installs it). PyYAML and
  Checkov are pinned by version, not by hash (Terraform and TFLint are pinned by SHA-256).
- Not run offline at all: Policy Analyzer, real IAM, Cloud Run, Cloud SQL, Workflows, Scheduler,
  budgets; their rows stay PENDING VALIDATION.

## 4. Checkov triage (v0.2.0)

Every skip is inline next to the resource with its reason; none hides a failing guardrail that
the project claims.

**Review before integration (A-04, 2026-12-11):** the 13 inline skip declarations (23 results
across module instances) were re-read against the code. All 23 kept: each either records a design
decision with its own test (backups off, versioning per bucket, external IP only by variable with a
mutation test, TLS by `ENCRYPTED_ONLY`) or a cost/volume trade-off documented here. One related
gap found and fixed: the state bucket's noncurrent-version purge could remove the last version of
a deleted lease; the purge now also requires 20 newer versions (`noncurrent_min_newer`, bootstrap
test). No skip hides a guardrail the project claims.

| Check | Resource | Decision |
|---|---|---|
| CKV_GCP_6 (client certificates) | Cloud SQL | skip: `ENCRYPTED_ONLY` enforces TLS; client certificates would change upstream connections (Auth Proxy evaluated in S-02) |
| CKV_GCP_14 (backups) | Cloud SQL | skip: campaign instances are ephemeral; backups add cost and retained residue (RG-21); a test asserts backups **off** |
| CKV_GCP_79 (latest major) | Cloud SQL | skip: PostgreSQL 16 is the upstream baseline (Q-01) |
| CKV2_GCP_13, CKV_GCP_110, CKV_GCP_111 (log every duration/statement, pgAudit) | Cloud SQL | skip: log volume and cost without a requirement; `log_statement=ddl` and eight other logging flags **were added** to satisfy the rest |
| CKV_GCP_26 (flow logs) | subnetwork | skip: billed ingestion; enabled per security campaign by decision |
| CKV_GCP_38, CKV_GCP_84 (customer keys) | VM disk, Artifact Registry | skip: Google-managed encryption by design (doc 03) |
| CKV_GCP_40 (public IP) | control VM | skip: the access config exists only when `external_ip` is true (Q-14); default and tests: none; mutation test detects an always-on IP |
| CKV_GCP_62 (bucket access logs) | buckets | skip: Cloud Audit Logs are the audit source |
| CKV_GCP_78 (versioning) | buckets | skip: an input; on for state and evidence (tested), off for the ephemeral lakehouse |
| CKV_GCP_125 (GitHub OIDC `sub`) | WIF provider | skip: the check wants an `assertion.sub` comparison (names); the condition uses numeric IDs, ref, environment and workflow (doc 12) |
