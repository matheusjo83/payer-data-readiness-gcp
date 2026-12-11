# 07. Security model and guardrails

Status: revised 2026-12-11 for the owner's decisions: **no organization** (Q-03, ADR 0010),
two projects (Q-10, ADR 0003), security baseline of the approval brief §3. Labels as in
document 03 ([I], [D], [H], [E], [P], [A]). The machine-checked source of truth for identities and
bindings is `infra/iam/policy.json` (v0.2.0); threat model in
[doc 18](18-threat-model.md).

**Principle (carried from AWS document 19 [I]):** IAM is the boundary. Code checks are defence
in depth and are never presented as equivalent to an IAM restriction. Where GCP cannot express a
restriction, this document says so and proposes isolation, compensating controls and negative
tests, with the residual risk listed for explicit approval.

## 1. What GCP offers, and what it does not (findings)

| Mechanism | What it can do | What it cannot do | Source |
|---|---|---|---|
| **Labels** | Cost allocation, inventory filters, billing export | **No allow or deny policy support**; removable at any time by anyone who can update the resource | [D] tags overview, "Tags and labels" table |
| **Resource Manager tags** | Referenced by allow **and** deny policy conditions (`resource.matchTag`); defined at **organization or project** level; inherited down the hierarchy | Only some resource types accept tag bindings [P per service]; an identity with `tagUser` on a value can bind or unbind it | [D] tags overview, tags-access-control |
| **IAM Conditions** | `resource.name`, `resource.type`, `resource.service`, time, tags | "Only some resource types" support conditions on resource attributes [D]; conditions cannot be used with basic roles [D] | [D] conditions overview |
| **IAM Deny policies** | Deny listed permissions on an org, folder or **project**; conditions on tags | Managing them requires `roles/iam.denyAdmin` "on the organization" [D]: **unavailable here** (Q-03) | [D] deny-access, deny-overview |
| **Organization policies** | Constraints such as disabling service account key creation, restricting resource locations | **Unavailable: the account has no organization** (owner, Q-03) | owner's console check |
| **Project boundary** | Roles granted only on a project; cross-project access must be granted explicitly | — | [D] IAM model |

**Consequence:** the AWS G1/G2 pattern (deletes allowed only where `aws:ResourceTag` matches,
tag removal denied) **does not port literally**. Labels give no authorization at all; tags help
only where both the service and the resource type support conditions; Deny probably needs an
organization. The GCP-native answer is **project isolation** (document 03 §5, option P-2), plus
tags where supported, plus tested code checks. Without an organization this is the whole toolbox:
section 6 lists what cannot be reproduced.

## 2. G1 and G2 on GCP

| AWS finding [I] | GCP restatement | Proposed control | Type |
|---|---|---|---|
| G1: cleanup deletes not scoped by tag | Cleanup could delete resources it does not own | Cleanup SA has roles **only on the campaign project**; the campaign project holds nothing permanent; IAM Conditions on `resource.name` prefixes `pdr-<deployment>` where the service supports them [P per service]; the code cross-checks registry ∩ Terraform state ∩ labels before any delete and blocks on divergence | IAM (project) + IAM condition (partial) + code |
| G2: control tags removable or rewritable | Labels are freely editable; ownership could be forged | Ownership is **not** derived from labels alone: registry (in the control project, not writable by run/cleanup SAs) + Terraform state + labels must agree. Where tags are used, no operational SA holds `tagUser`/`tagAdmin` | IAM (no tag roles) + code |

## 3. Identities (one per responsibility)

Automation identities live in the **control project**; runtime identities (what workloads run as)
live in the **campaign project** (ADR 0003). Roles are **custom roles with explicit permission
lists**, defined in the project where they are granted, so that each identity's permission set is
inspectable and testable offline (`tools/iam/check_policy.py`). Exact lists: `infra/iam/policy.json`
[P: every permission name to be confirmed with `gcloud iam list-testable-permissions` at G-08].

| SA | Project | Trusted by | Holds | Must never |
|---|---|---|---|---|
| owner (bootstrap) | — | the owner's own login (`gcloud auth application-default login`), gated | Owner on both new projects (implicit as creator) | exist as a key; be used by GitHub |
| `pdr-deploy` | control | env `gcp-campaign` + `campaign.yml` | campaign: create/update campaign resources; actAs on the three runtime SAs only; control state bucket: objects under `campaigns/`, `registry/`, `leases/` | IAM or Service Usage administration on either project; delete anything; touch `bootstrap/`, `guardrails/`, evidence, scheduler, watchdog |
| `pdr-run` | control | env `gcp-campaign-run` + `campaign.yml` | campaign: run jobs and workflows, read campaign secrets; evidence bucket: create objects under `campaigns/` | create or delete infrastructure; overwrite or delete evidence |
| `pdr-cleanup` | control | env `gcp-campaign-cleanup` + `cleanup.yml`/`campaign.yml` | campaign: get/list/delete campaign resources; state bucket: `campaigns/`, `registry/`, `leases/` | create anything; IAM administration; delete evidence or state history |
| `pdr-audit` | control | env `gcp-audit` + `campaign.yml`/`cleanup.yml`/`audit.yml` | both projects: read-only inventory, IAM policy read, SA key listing | write anything but its report prefix |
| `pdr-publish` | control | env `gcp-publish` + `publish.yml` | Artifact Registry repository: upload | deploy or run |
| `pdr-watchdog` | control | Cloud Scheduler only, **no GitHub trust** | campaign: list/get + stop/delete billable resources; state bucket: read registry, write `leases/`, `watchdog/` | modify itself, the scheduler, IAM, state history |
| `pdr-job-runtime` | campaign | Cloud Run Jobs (pipeline) | campaign: Cloud SQL client, lakehouse bucket objects, its secrets | anything administrative |
| `pdr-api-runtime` | campaign | Cloud Run service (API stack) | campaign: Cloud SQL client, its secrets | anything administrative |
| `pdr-workflow-runtime` | campaign | Workflows | campaign: run the pipeline jobs | anything administrative |

No identity gets a basic role (Owner, Editor, Viewer), `iam.serviceAccountKeyAdmin`, any
`*.setIamPolicy` permission, Service Usage administration, `iam.serviceAccounts.getAccessToken` on
another SA except through the documented WIF path (doc 12), or `roles/iam.serviceAccountTokenCreator`.

## 4. Protections per sensitive operation

| Threat | Mechanism actually supported | Residual risk | Negative test |
|---|---|---|---|
| Delete resources outside the project | Roles only on the campaign project [D] | none known | cleanup SA calls a delete in the control project → 403 (level A test) |
| Delete permanent or shared resources | Nothing permanent in the campaign project (P-2) | a mistakenly placed permanent resource | preflight inventory fails if a non-campaign resource exists in the campaign project |
| Delete evidence | Evidence bucket in the control project; no delete role for campaign SAs; retention policy (unlocked until approved) [D] | owner can remove an unlocked policy | delete by cleanup SA → 403 |
| Rewrite ownership labels | Not preventable by IAM [D] | yes, accepted only with code cross-check | mutation test: altered label → cleanup refuses |
| Privilege escalation | No IAM admin roles; `actAs` for deploy only on the three runtime SAs, granted on each SA resource [P] | `iam.serviceAccounts.actAs` scope to be tested | deploy SA tries to attach the watchdog SA to a job → 403 |
| Disable the watchdog from the campaign side | Watchdog IAM on the campaign project changeable only with `setIamPolicy` (nobody automated has it); APIs disabled only with Service Usage admin (nobody automated has it) | owner | deploy SA calls `projects.setIamPolicy` / `services.disable` → 403 |
| Forge registry or labels so the watchdog never acts | Hard age cap in the campaign project independent of registry and labels (doc 11 §2) | a forged registry entry delays action until the cap | simulated: forged `expires_at` → cap still selects (offline test) |
| Create SA keys | No key admin role; **no organization policy available** (Q-03) | relies on roles only; the owner can still create keys | `keys.create` by each SA → 403; audit lists user-managed keys (must be zero) |
| Modify own permissions | No `setIamPolicy` on own SA or projects | — | each SA calls `setIamPolicy` → 403 |
| Disable recovery | Watchdog SA, scheduler and job live in the control project; campaign SAs hold no role there except bucket-scoped object access | — | deploy SA updates the scheduler job → 403 |
| Touch Terraform backend | Bucket-level IAM with object prefix conditions (`resource.name.startsWith(...)`) [P: GCS supports conditions on object names] | — | cleanup SA writes `bootstrap/` → 403 |
| Cost runaway | Preventive limits (max instances, timeouts, TTL, watchdog); budgets alert only, not a cap [D] | billing data delay of hours [D] | lifecycle simulation with clock advanced |

Validation levels follow the AWS matrix idea (doc 20 [I]): S static, P plan, M policy
troubleshooter/analyzer [P], A real call outside a campaign, C only in C1. A passing Terraform test
is level S and never proves that IAM refuses a call.

## 5. Data and claims

Synthetic data only. No HIPAA, CMS or production-readiness claim. Sanitizer patterns for GCP shapes
(project numbers, `projects/…/serviceAccounts/…`, SA emails, Cloud SQL connection names, `run.app`
URLs, signed URLs) before any evidence is published.

## 6. Guarantees that cannot be reproduced without an organization (Q-03)

"Compensating control" never means equivalent. Each row stays **NOT EQUIVALENT** until evidence
(a real negative test, level A) shows the specific threat is covered, and even then only for that
threat.

| Organizational guarantee | Status here | Compensating control (not equivalent) | Validation |
|---|---|---|---|
| IAM Deny policies (deny a permission regardless of grants) | unavailable | no automated identity is granted the permission at all; custom roles with explicit lists; mutation tests | S offline; A at G-08 |
| Org policy `iam.disableServiceAccountKeyCreation` / key upload | unavailable | no key admin role; Terraform tests forbid key resources; audit lists user-managed keys | S offline; A at G-08 |
| Org policy `iam.workloadIdentityPoolProviders` (allowed issuers) | unavailable | only the owner can create pools/providers (no automated identity holds `iam.workloadIdentityPools.*`) | S offline; A at G-07 |
| Org policy `gcp.resourceLocations` (allowed regions) | unavailable | Terraform variable validation (`us-central1` only); audit inventory by location | S offline; C1 audit |
| Org policy `sql.restrictPublicIp` / `sql.restrictAuthorizedNetworks` | unavailable | `ipv4_enabled = false` asserted by Terraform tests; audit | S offline; C1 audit |
| Org policy `storage.publicAccessPrevention`, `storage.uniformBucketLevelAccess` | unavailable | set per bucket by the module and asserted by tests | S offline; A |
| Org policy `iam.allowedPolicyMemberDomains` (domain-restricted sharing) | unavailable | static check: no `allUsers` / `allAuthenticatedUsers` / external members in any binding | S offline |
| Org policy `compute.skipDefaultNetworkCreation` | unavailable | preflight fails if a `default` network exists; owner deletes it after enabling Compute (doc 16) | A at G-05 |
| Org policy `iam.automaticIamGrantsForDefaultServiceAccounts` | unavailable | explicit runtime SA everywhere (test); bootstrap removes Editor from the default compute SA | S offline; A at G-05 |
| Org policy `iam.disableCrossProjectServiceAccountUsage` | unavailable (default behaviour not established [H]) | runtime SAs live in the campaign project, so no cross-project attachment is designed in | S offline |
| VPC Service Controls perimeter (exfiltration boundary) | unavailable [H: needs an organization's access policy] | no perimeter; least privilege, synthetic data only, private IP | none: **accepted residual risk** |
| Folders and hierarchical firewall policies | unavailable | project-level firewall rules in Terraform | S offline |
| Aggregated organization log sinks, organization audit configuration | unavailable | per-project Admin Activity audit logs (always on, free [D]); audit SA reads both projects | A |
| Separation of duties between human administrators | unavailable (single owner) | procedure, gates, work log | none |
| Protection from the owner's own identity | not a goal of any control | break-glass procedure, audit, work log | none |
