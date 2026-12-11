# ADR 0001 — Serverless hybrid as the primary GCP architecture

Status: **accepted, conditional** · proposed 2026-12-11 (v0.1.0) · accepted by the owner
2026-12-11 (Q-04). The approval is conceptual: spikes S-01..S-03 (doc 19), tests and validations
are still required, and any change found necessary is brought back for review with its evidence.

**Context.** Upstream v3.10.0 is a Docker Compose system (two PostgreSQL 16 databases, two HAPI
servers, Python services, batch steps). The goal is functional equivalence with a cloud-native,
ephemeral, auditable design representative of a production-like environment, within the USD 50
cumulative budget, and a later technical, operational and financial comparison with Docker
Compose, AWS and Azure. It is not architectural equivalence with AWS.

**Decision.**

- Pipeline steps as **Cloud Run Jobs** (one image, one step per execution).
- The API stack (HAPI ×2, SMART authorization server, gateways) as a **Cloud Run service with
  sidecars**, internal ingress, one instance — *subject to spike S-03*, which also measures whether
  separate services are better.
- **Cloud SQL for PostgreSQL 16** Enterprise zonal ×2 (legacy; catalog + HAPI databases).
- **GCS** for the lakehouse, inputs and evidence; DuckDB, DuckLake, dbt and Splink unchanged.
- **Workflows** for ordering; Cloud Scheduler only for the watchdog.
- **Compute Engine + upstream Compose (G-A) as the 1x experimental control group.**
- Private communication without NAT or public IP for internal components, as far as technically
  feasible (ADR 0006).
- HAPI kept; GCP managed services are not substituted where that would compromise functional
  equivalence (ADR 0009).

**Alternatives.** G-A as primary (most faithful, least cloud-native); managed rewrite with
BigQuery/Healthcare API (breaks equivalence); GKE (cost and operations without a requirement).

**Consequences.** Adapters for Docker-calling checks; in-memory filesystem constraints; failure
checks may not be shown equivalent; details in docs 03, 15 and 19. Terraform modules for every
component exist offline from v0.2.0; nothing is applied.
