# 01. Objectives and scope

Status: accepted (owner approval brief §1, 2026-12-11).

**Objective.** Implement Payer Data Readiness on GCP with an architecture representative of a
production-like environment, preserving functional equivalence with the original and enabling a
later technical, operational and financial comparison between local Docker Compose, AWS, GCP and
Azure: portability to cloud-native architectures, performance, scalability, security, governance,
interoperability, resilience, operational complexity and cost. In detail: reproduce the functionality of Payer Data Readiness (upstream, pinned release) on
Google Cloud in a secure, auditable, cost-controlled and documented way, and collect evidence for a
technical article on implementing it on AWS, GCP and Azure **individually**: portability,
replicability, adaptation, engineering effort, decisions, security, operations, automation, costs,
performance, limitations, recovery and reproducibility.

**Not objectives.** Rankings, vendor recommendations, competitive conclusions; architectural
equivalence with AWS; HIPAA, CMS or production claims; use of real data.

**Success.** Functional equivalence where demonstrable, with objective criteria (doc 08), within
the approved cumulative budget (USD 50; C1 target USD 3, limit USD 5), with every limitation and negative result recorded.

**Scope boundaries.** The upstream is read-only; the AWS project is read-only and keeps evolving;
the GCP project creates no operational dependency on either.
