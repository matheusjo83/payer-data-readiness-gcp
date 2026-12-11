# ADR 0003 — Control project and campaign project

Status: **accepted** · 2026-12-11 (Q-10), revised the same day for the no-organization
environment (Q-03, ADR 0010)

**Context.** GCP labels carry no authorization; tags and IAM Conditions cover only some resource
types; IAM Deny and organization policies are unavailable (no organization, ADR 0010). The project
is the strongest IAM boundary the environment offers.

**Decision.**

1. A **permanent control project** holds the independent mechanisms: Terraform state, registry,
   leases, evidence, Artifact Registry, the WIF pool and provider, the automation service accounts
   (deploy, run, cleanup, audit, publish, watchdog), the watchdog job and its scheduler.
2. A **temporary campaign project** holds only ephemeral campaign resources and the **runtime**
   service accounts that campaign workloads run as (pipeline job, API service, Workflows). Runtime
   SAs live in the campaign project so that no cross-project service-account attachment is needed
   (whose default without an organization is not established here [H]).
3. Campaign identities (deploy, run, cleanup) hold custom roles **only on the campaign project**,
   plus object-prefix-conditioned access to their own state prefix, registry and lease objects in
   the control project. They hold nothing that modifies, deletes or disables the control
   mechanisms: no IAM administration on either project, no Service Usage administration, no
   access to the scheduler or the watchdog job, no deletion on the state or evidence buckets.
4. Campaign custom roles are defined **in the campaign project** (a project-level custom role can
   only be granted inside its project [D]); watchdog and audit roles likewise.
5. The watchdog adds a **hard age cap** that needs neither labels nor registry: nothing billable
   may live in the campaign project longer than the cap (doc 11 §2), because nothing permanent
   belongs there.
6. Both projects are new. The existing project "My First Project" is never used, modified or
   deleted (Q-03).

**Alternatives.** One project (weakest); one new project per campaign (strongest cleanup, but
project creation by automation without an organization needs the owner's identity; revisit after C1).

**Consequences.** Cleanup cannot reach permanent resources by construction, if IAM behaves as the
static model says; that is **validated only by real negative tests (level A, G-08)**. The campaign
project must be audited empty of foreign resources at each preflight. The source of truth for
bindings is `infra/iam/policy.json`, checked by `tools/iam/check_policy.py` and its mutation tests.
