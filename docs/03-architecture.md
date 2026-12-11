# 03. GCP architecture

Status: **conditionally approved** by the owner on 2026-12-11 (Q-04; ADR 0001). The approval is
conceptual: spikes S-01..S-03 ([doc 19](19-technical-spikes.md)), tests and validations are
still required. Region us-central1 approved (Q-02). No organization (Q-03, ADR 0010). Nothing is
built or deployed. GCP spend: USD 0.00. No authenticated GCP call has been made.

Labels used in this document:

- **[I]** confirmed by inspection of a repository;
- **[D]** confirmed by official documentation or pricing page (read 2026-12-11, sources in
  [evidence/v0.1.0/discovery-sources.md](evidence/v0.1.0/discovery-sources.md));
- **[H]** technical hypothesis;
- **[E]** estimate;
- **[P]** pending validation;
- **[A]** depends on authorization.

## 1. What the workload needs (requirements, from upstream v3.10.0 [I])

| ID | Requirement | Source |
|---|---|---|
| RQ-01 | Two PostgreSQL 16 databases kept apart: the legacy source with logical decoding through **wal2json** (`format-version 2`) and a WAL cap (`max_slot_wal_keep_size`), and the DuckLake catalog | `docker-compose.yml`, ADR 0004/0008 upstream |
| RQ-02 | HAPI FHIR R4 `hapiproject/hapi:v8.12.0-2`, two servers (Patient Access; Provider Access and Payer-to-Payer), each on PostgreSQL since v3.9.0 | `docker-compose.yml` (`fhir-db`) |
| RQ-03 | Python services: the SMART authorization server and four gateways (patient, provider, provider with short export expiry, auth) | `fhir/gateway`, `fhir/auth` |
| RQ-04 | Batch steps that mirror the `make` targets: `seed`, `pbm`, `synthea` (Java 17), `ingest`, `slot-drill`, `dbt`, `conformance`, `fhir-publish`, API checks, `fhir-validate-all` (HL7 validator, Java), `cdc-check`, `dq-*`, `fhir-reference-audit` | `Makefile`, `.github/workflows/ci.yml` |
| RQ-05 | A DuckLake data path shared by every step (Parquet), the catalog in PostgreSQL | `ingestion/lakehouse.py` |
| RQ-06 | Outbound HTTPS to tx.fhir.org and package registries during validation; Synthea, validator and code-system downloads (pre-staging possible) | upstream README, AWS ADR 0004 |
| RQ-07 | Failure checks that stop, start, kill and restart services (`fhir-failure-check`) and `docker exec`/`ps`/`logs` calls in the harness | upstream `Makefile`, AWS 0.3-x findings |
| RQ-08 | The k6 benchmark (`grafana/k6:2.4.0` by digest) inside the network | `Makefile` `K6_IMAGE` |
| RQ-09 | Evidence packages (manifest, sanitized logs, `SHA256SUMS`) exported before teardown | upstream ADR 0002 |
| RQ-10 | Orchestration equivalent to the Airflow DAGs: ordered steps, retries, a mutual exclusion on the dbt build, schedules (30 min, 5 min) | `airflow/dags` |

## 2. Alternatives evaluated inside GCP

| | G-A: one VM with the Compose stack | **G-B: serverless hybrid (recommended)** | G-C: managed-service rewrite | G-D: GKE |
|---|---|---|---|---|
| Compute | Compute Engine VM running upstream Compose unchanged | Cloud Run Jobs (pipeline), one Cloud Run service with sidecars (API stack) | Dataproc / BigQuery / dbt-bigquery, Cloud Healthcare API | GKE Autopilot pods |
| Databases | Containers on the VM disk | Cloud SQL for PostgreSQL 16 (two instances) | BigQuery + Healthcare API | Cloud SQL or StatefulSets |
| Fidelity to upstream | Highest (same topology) | High; adapters needed (RQ-07) | Low: changes the engine under the tests, so equivalence collapses | High |
| Cloud-native demonstration | Low | High | Highest | Medium |
| Ephemerality | VM only | Per task / per instance | Mixed | Cluster fee while it exists |
| Cost per C1 [E] | Lowest (VM ~ hours) [P: E2 prices not extracted] | USD 2.44 with contingency (doc 06) | Not priced: rejected on fidelity | Cluster management fee plus nodes; rejected on cost and complexity |
| Main risk | Not a cloud-native demonstration | Cloud Run in-memory filesystem; DuckDB on GCS; failure-check adapters | Equivalence becomes unprovable | Operational overhead without a requirement for it |

**Recommendation: G-B, with G-A kept as a 1x "sidecar control"**, the same role the AWS
project gave its alternative A. G-A isolates the effect of Cloud SQL and Cloud Run from the effect
of the code. This is a recommendation, not a literal translation of AWS: GCP's IAM model pushes
the isolation boundary to the **project** level (section 5 and document 07), and Cloud Run's
container contract changes the storage design (section 4.3).

**Cloud Healthcare API is not adopted** as a HAPI replacement. Reasons [D]: "Most extended
operations aren't implemented" for R4; its bulk export "isn't an implementation of the FHIR Bulk
Data draft specification"; upstream depends on HAPI behaviour, its `$export`, and the PDex
operations in the gateway. Substituting it would make every API check NOT SHOWN EQUIVALENT by
construction. It can be studied later as a separate, labelled experiment (backlog item 0.9-x).

## 3. Diagram (G-B)

```
                    GitHub Actions (main only, protected environments)
                         │ OIDC token
                         ▼
     ┌──────────────── control project: pdr-gcp-control ─────────────────────────────┐
     │ Workload Identity Pool + GitHub provider (attribute condition on repo/owner IDs)│
     │ Automation SAs: deploy, run, cleanup, audit, publish, watchdog (custom roles)   │
     │ GCS: tf-state (versioned)  registry/  leases/  evidence (retention, versioned)  │
     │ Artifact Registry (images by digest)                                            │
     │ Cloud Scheduler ──► Cloud Run Job "watchdog" (dry-run until approved)           │
     │ Budget alerts → Pub/Sub (alert only; not a cap)                                 │
     └───────────────────────────────┬────────────────────────────────────────────────┘
                                     │ cross-project IAM (campaign roles only)
     ┌──────────────── campaign project: pdr-gcp-campaign (ephemeral content) ───────┐
     │  VPC (custom, one subnet, no NAT)   Private Services Access range              │
     │                                                                                │
     │  Workflows ──► Cloud Run Jobs (pdr-pipeline image, step = make target)         │
     │                 │ Direct VPC egress (private ranges only)                      │
     │                 ├──► Cloud SQL PG16 "legacy"  (private IP, wal2json, slot cap) │
     │                 ├──► Cloud SQL PG16 "catalog" (DuckLake catalog + HAPI DBs)    │
     │                 └──► GCS lakehouse bucket (DuckLake Parquet, per deployment)   │
     │                                                                                │
     │  Cloud Run service "api" (internal ingress, min=max=1, instance-based billing) │
     │    containers: hapi-patient, hapi-provider, fhir-auth, gateway-patient,        │
     │                gateway, gateway-expiry   (sidecars, localhost)                 │
     │  Runtime SAs: job-runtime, api-runtime, workflow-runtime (no admin roles)      │
     │  Secret Manager (SMART keys, DB passwords)   Cloud Logging / Monitoring        │
     └────────────────────────────────────────────────────────────────────────────────┘
       Internet egress (tx.fhir.org, package registry): Cloud Run default egress, not NAT [H]
```

## 4. Service-by-service justification

Each row gives the requirement, why the service, the alternatives inside GCP, limits, billing,
provisioning, deletion and the evidence needed.

### 4.1 Compute

| Service | Requirement | Why | Alternatives | Limits | Billing | Provision / delete | Evidence |
|---|---|---|---|---|---|---|---|
| **Cloud Run Jobs** (pipeline) | RQ-04 | One image, one step per execution, exit code contract (AWS `pdr-step` idea, re-implemented); scales to zero | Compute Engine (G-A); Batch | Task timeout up to 168 h; memory 512 MiB to 32 GiB; up to 8 vCPU [D]. Writable filesystem is **in memory** [D]. No Docker daemon or privileged containers [D] | Per vCPU-second and GiB-second, USD 0.000018 and 0.000002 (us-central1) [D] | Terraform in the campaign state; executions are service-created and swept by label | Execution IDs, exit codes, CPU model, `results/<step>.json` |
| **Cloud Run service with sidecars** (API stack) | RQ-02, RQ-03, RQ-07 | Keeps upstream's localhost topology for the API stack; one instance, internal ingress | Six separate services (more network config, harder failure checks); VM (G-A) | Failure checks that stop one container cannot be done by the platform: adapter needed [H]; HAPI cold start minutes [H] | Instance-based billing while the instance lives | Terraform; `min=max=1`; deleted with the campaign | Revision, container digests, startup times |
| Compute Engine | Sidecar control (G-A) only | Faithful topology | — | Public IP or NAT needed for egress | Per VM-hour plus USD 0.005/h external IPv4 [D] | Campaign state | Same as upstream |
| GKE | — | Not justified | — | — | — | Not used | — |

### 4.2 Databases

| Service | Requirement | Why | Limits | Billing | Evidence |
|---|---|---|---|---|---|
| **Cloud SQL for PostgreSQL 16, Enterprise, zonal** ×2 (legacy; catalog + HAPI databases) | RQ-01, RQ-02 | wal2json is supported, both `format-version` variants [D]; `cloudsql.logical_decoding=on` (restart) [D]; a REPLICATION user in `cloudsqlsuperuser` [D]. Separate instances keep catalog writes out of the legacy WAL that the slot drill measures (lesson from AWS ADR 0005 [I]) | No true superuser: `postgres` lacks SUPERUSER and REPLICATION [D]; whether `pg_switch_wal()`/`CHECKPOINT` are allowed is unknown [P]; `max_slot_wal_keep_size` listed as a flag [P: read from a summary]; minimum 10 GB disk | USD 0.0413 per vCPU-h and 0.007 per GiB-h; SSD 0.000232877 per GiB-h [D] | `SHOW server_version`, wal2json version, a test slot, flag values |
| BigQuery | none | No proven analytic need; would change the engine | — | — | Not used |
| AlloyDB | none | Over budget for the purpose [H] | — | — | Not used |

Deletion protection is off on campaign instances, automated backups off, no final backup; the
residual audit checks for **retained backups after deletion** [P: behaviour to confirm].

### 4.3 Storage and the DuckLake data path

Cloud Run writes its local filesystem to memory [D], and each step is a separate execution, so the
lakehouse must live outside the container. Options, to be decided by a spike (backlog 0.3-02):

| Option | How | Credentials | Upstream change | Status |
|---|---|---|---|---|
| S1 | DuckDB `httpfs` with a `gs://` path | DuckDB's GCS support is S3-interoperable with **HMAC keys** [H], a long-lived key, which conflicts with the no-permanent-keys principle | Patch similar to AWS patch 0001 | Needs a risk decision; not recommended |
| S2 | DuckDB with a short-lived OAuth bearer token from the metadata server, if DuckDB 1.5.6 supports it for GCS [P] | Service account identity, no key | Adapter at attach time | **Preferred if the spike confirms support** |
| S3 | Cloud Run **Cloud Storage volume mount** (gcsfuse), path unchanged | Service account identity | None to the data path | Fallback; POSIX semantics and performance to measure; DuckLake writes immutable Parquet files [H] |
| S4 | In-memory volume | — | — | Rejected: data does not survive between steps |

GCS buckets: `lakehouse` (per deployment, campaign project, deleted at teardown), `inputs`
(pre-staged third-party inputs with SHA-256, AWS ADR 0004 lesson [I]), `evidence` (control project,
retention policy unlocked, object versioning), `tf-state` (control project, versioning, soft delete).
Soft-deleted and noncurrent objects are billed [D], so lifecycle rules bound them.

### 4.4 Orchestration

**Workflows** runs the ordered steps through the Cloud Run Jobs connector, with per-step retries
and timeouts. **Cloud Scheduler** triggers the watchdog and, only in a sustained-operation
scenario, the 30-minute refresh and 5-minute slot monitor. The dbt mutual exclusion and the
campaign exclusion use the **GCS lease** (document 10). Pub/Sub is not needed for the campaign;
it is used only by the budget alert.

### 4.5 Networking

One custom VPC in the campaign project, one subnet (at least /26 for Direct VPC egress [D]),
Private Services Access for Cloud SQL private IP, **no Cloud NAT and no external IP**. Jobs use
Direct VPC egress with `private-ranges-only`, so public traffic (tx.fhir.org) uses Cloud Run's
default egress [H: inferred from documentation, to verify in C1]. Cloud SQL has no public IP.
Jobs that run over one hour "might experience connection breaks" with Direct VPC egress [D]: the
adapters must reconnect, and the benchmark must record breaks.

### 4.6 Security, identity, secrets

See document 07 (guardrails) and 12 (Workload Identity Federation). Secret Manager holds database
passwords and SMART client keys. Google-managed encryption (no CMEK: avoids key-deletion waiting
periods, the AWS ADR 0006 lesson [I]).

### 4.7 Observability

Cloud Logging with exclusion filters for HAPI debug noise (logging ingestion is USD 0.50/GiB [D]),
Cloud Monitoring built-in metrics, every resource and log line correlated by the label and field
`pdr_deployment_id`. Cloud Audit Logs (Admin Activity, free and always on) are the audit source.

### 4.8 Containers and supply chain

Artifact Registry in the control project; images referenced by digest only; SBOM (Syft) and a
scanner (Grype, offline in CI) per build; upstream base images pinned by digest (the AWS
`upstream.lock` digests are a reference, re-resolved here [P]); the k6 zlib finding (AWS D-65 [I])
re-checked before any load test.

## 5. Projects and isolation

| Option | Description | Isolation | Cost | Recommendation |
|---|---|---|---|---|
| P-1 | One project for everything | Weakest: GCP IAM conditions cannot scope most deletes by label (doc 07) | lowest | no |
| **P-2** | **Control project (permanent) + campaign project (ephemeral content)** | Campaign identities hold roles only on the campaign project; state, evidence, registry, WIF and watchdog are out of their reach by construction | same | **yes** |
| P-3 | P-2 plus a new campaign project per campaign, deleted after the audit | Strongest cleanup (project deletion) | project creation by automation needs an organization or a person [P] | revisit after C1 |

**P-2 approved (Q-10).** The owner confirmed the account has **no organization** (Q-03): no
organization policies, no IAM Deny (it needs `roles/iam.denyAdmin` on the organization [D]), no
folders, no VPC Service Controls. The design depends on none of them (ADR 0010); what cannot be
reproduced is listed in document 07 §6. Runtime service accounts live in the campaign project
and automation service accounts in the control project (ADR 0003). The existing project "My First
Project" is never used, modified or deleted.

## 6. Region

**Approved: us-central1** (Q-02). Resources stay in this region; any exception is documented
and justified. Original rationale [E]: Its prices are the ones confirmed on the official pages
(the tables render us-central1 by default) [D]; Cloud Run's free tier is defined on us-central1
pricing [D] (not assumed). us-east1 is listed in the same Cloud Run and Cloud SQL selectors [D]
but its prices were not extracted [P]. Single region, single zone for Cloud SQL. Final choice is
decision Q-02, after the availability check of every service in document 16.
