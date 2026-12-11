# ADR 0010 — Design for a GCP account without an organization

Status: **accepted** · 2026-12-11 (Q-03: the owner confirmed "No organization" in the console)

**Context.** Without an organization there are no organization policies, no IAM Deny (managing
Deny policies needs `roles/iam.denyAdmin` on the organization [D]), no folders, no VPC Service
Controls perimeter (access policies belong to an organization [H]), no aggregated organization
log sinks and no organization-level secure-by-default constraints. The owner's user is the only
human principal and is Owner of every project it creates.

**Decision.**

1. No organization is created; nothing depends on IAM Deny, organization policies, folders or
   VPC Service Controls.
2. The existing project "My First Project" is not used, modified or deleted.
3. Isolation rests on the **project boundary** (ADR 0003), **custom roles with explicit
   permission lists** (so the permission set of each identity is inspectable offline), resource-
   level bindings instead of project-level ones wherever possible, and IAM Conditions on object
   names in the control buckets.
4. Every guarantee an organization would give is listed in doc 07 §6 with its compensating
   control, and **each compensating control is labelled "not equivalent"** until evidence shows
   otherwise. No document may present one as equivalent to an organizational control.
5. Specific compensations: Terraform tests forbid key resources (`google_service_account_key`,
   `google_storage_hmac_key`); the audit lists user-managed keys of every SA (must be zero); every
   Cloud Run job/service sets an explicit runtime SA (never the default compute SA); bootstrap
   removes the automatic Editor grant of the default compute SA; preflight fails if a `default`
   network exists in either project; Cloud SQL `ipv4_enabled = false` is enforced by tests, not by
   an organization constraint.

**Consequences.** The residual risks (doc 18) are accepted only by explicit owner approval at
G-08. The owner's own identity is out of scope of every technical control: a mistake made with it
is mitigated only by procedure (doc 16) and audit.
