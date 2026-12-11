# 00. Project context and discovery findings

Status: discovery, GCP v0.1.0, 2026-12-11. Labels as in document 03. Sources and commit SHAs in
[evidence/v0.1.0/discovery-sources.md](evidence/v0.1.0/discovery-sources.md).

## 1. The original project (functional reference) [I]

`matheusjo83/payer-data-readiness`, MIT, latest release **v3.10.0** (Phase 12, FHIR referential
integrity), commit `659ffa0de138ac3d9293a1387317a6646c96acaa`, published 2026-12-11T02:09:41Z,
annotated tag (first recorded as lightweight; corrected 2026-12-11, doc 02), `main` at the same commit. Upstream's own handoff says the planned evolution ended
with Phase 12 and the next phase needs a new decision.

What it is: a local, Docker-based payer lakehouse that migrates a legacy warehouse (bronze, silver,
gold), measures data quality, traces lineage and serves the data as FHIR.

| Area | Implementation |
|---|---|
| Sources | Legacy PostgreSQL 16 + wal2json (digest-pinned image), Synthea v4.0.0 FHIR R4 NDJSON, a PBM pipe-delimited feed |
| Lakehouse | DuckDB 1.5.6 + DuckLake (PostgreSQL catalog, Parquet), dbt-core 1.12.5 / dbt-duckdb 1.11.0 |
| Identity | Splink 5.0.0 with a deterministic baseline and a review seed |
| FHIR | SQL on FHIR v2 compiler (133/133 shareable tests), HL7 validator 6.10.4, CARIN BB 2.1.0, Da Vinci PDex 2.1.0, CRD/DTR/PAS 2.1.0 (payer side), HAPI FHIR `v8.12.0-2` ×2 on PostgreSQL |
| APIs | Patient Access; Provider Access and Payer-to-Payer through a Python gateway (PDex operations HAPI lacks); SMART App Launch and Backend Services from a minimal authorization server |
| X12 | **No X12 component.** Only X12 review action codes inside FHIR resources; "no X12 278" |
| Orchestration | Airflow 3.3.2 DAGs |
| Tests | CI on every PR (Quickstart + all FHIR checks), failure matrix (12 checks), k6 benchmark (pinned digest), scale benchmark 1×/10×/30×, Inferno kits, seeded defects, traceability matrix (51 requirements) |
| Evidence | Evidence packages (manifest with provenance, sanitized logs, `SHA256SUMS`), append-only quality-history branch |
| Known limits | identity gates fail at 10×/30× by design; HAPI H2 OOM at 10×; tx.fhir.org can change answers; NDC unpinned; one unexplained DuckLake commit conflict |

Observed pinning gaps upstream: `lakehouse-catalog` and `airflow-db` use `postgres:16` by tag; the
HAPI image by tag; `python:3.12-slim` by tag; GitHub Actions by version tag, not SHA. The GCP
project pins these itself (the AWS lock already resolved several digests [I]).

## 2. The AWS implementation (state observed 2026-12-11) [I]

Read in an independent clone of `main` (`1b8d7c1`). The owner's local checkout is on branch
`cleanup-workflow-lease` with **uncommitted changes** (another agent's active work) and was not
touched. Open PR #11 (lease and emergency cleanup).

- Releases v0.1.0–v0.7.0, all local and free CI; **AWS spend USD 0.00**; nothing deployed except
  the guardrails root (applied 2026-12-11) and a temporary OIDC role (since retired).
- Pinned upstream **v3.9.0** (`7920c4d`); v3.10.0 assessed, adopted after C1 and before C2 (D-74).
- Architecture B: ECS Fargate, RDS PostgreSQL 16 ×2, S3, Step Functions; alternative A (EC2 +
  Compose) kept as a sidecar control.
- Approach: upstream run **unmodified** through `pdr-step`, a `docker` shim and two listed build-time
  patches; equivalence harness against upstream with a repeat control.
- Security: one role per responsibility, GitHub OIDC trust per environment and workflow, shared
  explicit Deny statements, V-1 proved that IAM evaluates `job_workflow_ref`.
- Lifecycle: preflight → deploy → smoke → benchmark → export → destroy → audit → reconcile;
  watchdog Lambda (deployed disabled, dry-run); `cleanup.yml` designed (D-76), lease object with S3
  conditional writes (A-71, implementation in PR #11, not merged).
- G1/G2: cleanup EC2 deletes not tag-scoped and tag removal/rewrite possible; fixed offline (D-77),
  plan reviewed (D-78), **not applied**.
- Open: ci-matched x86_64 NOT SHOWN EQUIVALENT on tag v0.7.0 (0.8-09); k6 image Critical zlib CVE
  (C3 blocked); C1 not run; nothing proven on real AWS beyond the OIDC check and the guardrails apply.

## 3. Transferable learnings, AWS-specific parts, and what to avoid

| Item | Classification | Use in GCP |
|---|---|---|
| Workload contract (`pdr-step`, exit codes, `results/<step>.json`) | reusable concept | Re-implement or copy with provenance (decision Q-05) |
| Docker shim mapping upstream's `docker compose/exec/stats` calls | reusable concept, platform backend AWS-specific | New GCP backend; the refusal rule (exit 2, no silent skip) kept |
| Non-superuser slot drill adapter | reusable, verified only locally | Reuse logic; Cloud SQL behaviour unverified |
| Equivalence harness with upstream repeat control | reusable | Reuse method |
| Evidence package outer/inner format, sanitizer | reusable; patterns AWS-specific | Add GCP patterns |
| Lease protocol requirements | reusable; mechanism differs (S3 ETag → GCS generation) | Re-implement |
| Cost model with snapshot prices and `--set` | reusable concept | Re-implemented here (`tools/cost/estimate.py`) |
| IAM role split, guardrail Denies, tag conditions | **AWS-specific** | Not copied: GCP uses project isolation (doc 07) |
| Step Functions, ECS task definitions, RDS parameter groups | **AWS-specific** | Not used |
| Separate DB instance for catalog (WAL isolation) | reusable reasoning | Adopted |
| Pre-staged inputs with SHA-256 | reusable | Adopted |
| No NAT, public task IP | AWS-specific mechanism | GCP: no NAT, no public IP, default serverless egress [H] |
| **To avoid:** treating offline IAM tests as proof; one role for deploy and destroy; relying on `always()`; tag-only ownership; shared environments between roles; trusting a branch subject in environment jobs | lessons | Built into docs 07, 10, 11, 12 |
| **Experimental / unvalidated in AWS:** wal2json on managed PG, slot drill without superuser, DuckDB credential chain in a managed task, watchdog in act mode, lease on real storage, cleanup in execute mode | not evidence for GCP | Each re-validated on GCP |

The AWS work is **prior knowledge that reduces GCP effort**; the article must say so (doc 13).
