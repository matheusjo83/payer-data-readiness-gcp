# ADR 0006 — Private Cloud SQL, no NAT, no public IP

Status: **accepted, conditional** · 2026-12-11 (Q-04: "conforme viabilidade técnica")

Cloud SQL private IP through Private Services Access; Cloud Run Direct VPC egress with
`private-ranges-only`; public egress (tx.fhir.org) through Cloud Run's default egress
[hypothesis, verified first in C1]. No Cloud NAT (USD 0.0014/VM-h + 0.045/GiB) and no external IP
unless the hypothesis fails, which reopens this ADR. Inputs pre-staged in GCS with SHA-256. All
resources in us-central1 (Q-02); an exception needs a documented justification.

Known exception candidate: the G-A control VM runs upstream Compose, which pulls images and calls
tx.fhir.org. Without NAT or an external IP it has no internet egress. Decision Q-14 (Terraform
default: no external IP; the exception is a variable that is off).
