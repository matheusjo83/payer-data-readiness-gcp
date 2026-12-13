# 30. Bootstrap authorization package (A-09 §13)

Status: 2026-12-11. **Prepared for the owner's decision; nothing here is authorized or executed.**
Bootstrap is gates G-04 (permanent projects), G-05 (apply), G-06 (state migration), G-08 (IAM)
and G-10 (apply per root). This document is what the owner reviews before granting them. It
reuses the procedures already used twice in G-08 and S-01: isolated configuration, pre-flight,
watcher, cleanup, redacted evidence.

## 1. Scope

| In | Out (separate gates) |
|---|---|
| two permanent projects without organization (Q-03): `control` and `campaign`, billing linked, budgets in BRL | WIF pool and provider (G-07) |
| APIs from `roots/bootstrap` (control: IAM, IAM credentials, STS, Storage, Artifact Registry, Run, Scheduler, Logging, Resource Manager, Budgets, Service Usage, Firestore; campaign: IAM, Storage, Run, SQL Admin, Compute, Service Networking, Secret Manager, Workflows, Logging, Monitoring, Resource Manager, Service Usage) | enabling an API creates no resource; nothing is deployed under Run, SQL, Compute or Artifact Registry |
| buckets: state, evidence, genesis (versioned, uniform access, public access prevention; genesis soft delete 7 d, retention 90 d unlocked) | campaign infrastructure, Cloud SQL, Cloud Run, images (G-12) |
| Firestore database `pdr-leases` (named, never `(default)`; delete protection on; PITR off) | watchdog in act mode (G-11) |
| removal of the default Compute Engine service account's Editor grant | C1 and every campaign |
| budgets: cumulative and per line, in BRL at a conservative rate | |
| guardrails IAM (G-08 for the permanent projects): service accounts and custom roles of `infra/iam/policy.json` (43 bindings, 19 roles), **without keys** | |
| **authenticated validation of the hybrid lease** inside the acceptance (doc 26 §9): self-test ids, cost < USD 0.05 [E] | |

## 2. Identities and permissions during bootstrap

- **Who runs it.** The owner's account, through an isolated gcloud and Terraform configuration with
  short-lived user credentials. There are no keys, no HMAC and no automation identity at bootstrap
  time: WIF comes later, under G-07.
- **Roles granted.** Only the custom roles and bindings of the policy model, checked by the IAM
  checker (rules G1–G11, 0 findings). There is no Owner or Editor for automation.
- **The deploy identity cannot disable safety or cleanup.** It is created later, but the bindings
  prepared here already deny it watchdog, cleanup and lease-recovery permissions (checker
  mutations).
- **No organization means no IAM Deny and no organization policies.** The compensating controls
  (doc 07) are **not** equivalent, and are never presented as such.

## 3. Order and acceptance

1. **Pre-flight (read-only).** Checks: account, billing account, BRL currency, quota in
   us-central1, existing projects recorded and never touched, no default project, Terraform and
   provider versions pinned, plans reviewed.
2. **G-04.** Create both projects (random suffix, labels, no parent), link billing, create budgets.
3. **G-05.** `terraform plan` of `roots/bootstrap` with local state. The owner reviews the plan
   digest; then `apply`.
4. **G-06.** Migrate state to the state bucket; verify the local copy is removed and the remote is
   versioned.
5. **G-08/G-10.** Plan and apply of `roots/guardrails` with the reviewed digest. Then a negative
   test battery for the identities (403 on every denied permission, with impersonation and
   short-lived tokens only).
6. **Hybrid lease self-test** (doc 26 §9). Cases: acquire, renew, fence, release, conditional
   failures, genesis create-only (412), holder delete 403, admin recovery with an audit reference.
   Self-test ids `selftest-<date>-<n>`, kept as evidence.
7. **Inventory and evidence**, redacted. Ledger entries are marked `pending`.

Acceptance: every step above green; the inventory equals the plan, with nothing extra; no
user-managed keys; budgets visible.

## 4. Cost and deadlines

| Item | Estimate [E] |
|---|---|
| bootstrap session (APIs, buckets, Firestore, IAM, self-test) | < USD 0.10 |
| permanent control plane, idle | USD 1.62 per month (cost model `bootstrap_month`; the USD 3.00 line covers about 1.85 months) |
| envelope proposed for the session | USD 0.50, inside the bootstrap line (USD 3.00) |

- **Session window: 2 h.** Pre-flight and G-04 by +20 min; apply by +60; self-test by +90.
  Planned stop at +100.
- **Failure handling.** Unlike the spikes, the projects are **permanent**: a failure stops forward
  progress and keeps them. There is no automatic project deletion. Rollback is
  `terraform destroy` of the bootstrap root only after the owner decides; the evidence bucket is
  exported first.

## 5. Risks

| Risk | Mitigation |
|---|---|
| a permanent resource keeps billing after the session | idle cost known (1.62/month); budget alerts; monthly ledger projection (0.8-06) |
| state lost or exposed | versioned state bucket, uniform access, no public access, owner-only IAM until WIF |
| an identity with more rights than modelled | IAM checker in CI; post-apply negative battery; inventory diff |
| Firestore database deleted by mistake | delete protection; named database; no delete permission for automation |
| Unexpected APIs or charges | API list fixed in code; inventory after apply; budgets |
| No organization-level controls | stated limitation (Q-03); never presented as equivalent |

## 6. What the owner would authorize

To decide:

- G-04 (permanent projects);
- G-05 and G-06;
- G-08 and G-10 for `bootstrap` and `guardrails` only;
- the hybrid-lease self-test;
- the session envelope (proposed USD 0.50);
- the account and billing account to use.

Not part of this package:

- G-07 (WIF);
- G-11 (watchdog and cleanup in act mode);
- G-12 (images);
- G-13 and G-14 (campaigns and spikes);
- S-02 and S-03 authenticated.
