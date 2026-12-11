# Workload Identity Federation for GitHub Actions (ADR 0007, doc 12). The provider condition is
# rendered from infra/iam/policy.json exactly as tools/iam/wif.py renders it; the guardrails
# root's test compares both through tests/fixtures/wif_condition.json. Each GitHub-trusted SA is
# bound to one environment; the condition already pins each environment to its workflows,
# the branch and the numeric owner and repository IDs.

variable "project_id" {
  type = string
}

variable "policy_file" {
  type = string
}

variable "pool_id" {
  type    = string
  default = "pdr-github"
}

variable "provider_id" {
  type    = string
  default = "github-actions"
}

variable "github_owner_id" {
  description = "Numeric GitHub owner ID (never the name)."
  type        = string
  validation {
    condition     = can(regex("^[0-9]+$", var.github_owner_id))
    error_message = "Use the numeric owner ID: names can be re-registered."
  }
}

variable "github_repository_id" {
  description = "Numeric GitHub repository ID (never the name)."
  type        = string
  validation {
    condition     = can(regex("^[0-9]+$", var.github_repository_id))
    error_message = "Use the numeric repository ID: names can be re-registered."
  }
}

variable "github_repository" {
  description = "OWNER/REPO, used only inside job_workflow_ref comparisons."
  type        = string
}

variable "service_account_names" {
  description = "SA name -> resource name (projects/.../serviceAccounts/...)."
  type        = map(string)
}

locals {
  policy = jsondecode(file(var.policy_file))
  ref    = local.policy.github.ref
  envs   = local.policy.github.environments
  pairs = flatten([for env in sort(keys(local.envs)) : [for wf in local.envs[env].workflows :
    "(assertion.environment == \"${env}\" && assertion.job_workflow_ref == \"${var.github_repository}/.github/workflows/${wf}@${local.ref}\")"
  ]])
  condition = join(" && ", [
    "assertion.repository_owner_id == \"${var.github_owner_id}\"",
    "assertion.repository_id == \"${var.github_repository_id}\"",
    "assertion.ref == \"${local.ref}\"",
    "(${join(" || ", local.pairs)})",
  ])
}

resource "google_iam_workload_identity_pool" "this" {
  project                   = var.project_id
  workload_identity_pool_id = var.pool_id
  display_name              = "PDR GitHub Actions"
}

resource "google_iam_workload_identity_pool_provider" "github" {
  # checkov:skip=CKV_GCP_125:The check requires an assertion.sub comparison (names); Google recommends numeric repository_id and repository_owner_id instead, which the condition uses (doc 12 §1)
  project                            = var.project_id
  workload_identity_pool_id          = google_iam_workload_identity_pool.this.workload_identity_pool_id
  workload_identity_pool_provider_id = var.provider_id
  display_name                       = "GitHub Actions OIDC"
  attribute_condition                = local.condition
  attribute_mapping = {
    "google.subject"             = "assertion.sub"
    "attribute.repository_id"    = "assertion.repository_id"
    "attribute.owner_id"         = "assertion.repository_owner_id"
    "attribute.ref"              = "assertion.ref"
    "attribute.environment"      = "assertion.environment"
    "attribute.job_workflow_ref" = "assertion.job_workflow_ref"
  }
  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }
}

resource "google_service_account_iam_member" "github" {
  for_each           = local.envs
  service_account_id = var.service_account_names[each.value.service_account]
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.this.name}/attribute.environment/${each.key}"
}

output "attribute_condition" {
  value = local.condition
}

output "provider_name" {
  value = google_iam_workload_identity_pool_provider.github.name
}

output "posture" {
  value = {
    issuer          = google_iam_workload_identity_pool_provider.github.oidc[0].issuer_uri
    binding_roles   = distinct([for b in google_service_account_iam_member.github : b.role])
    binding_members = [for b in google_service_account_iam_member.github : b.member]
    mapping         = google_iam_workload_identity_pool_provider.github.attribute_mapping
  }
}
