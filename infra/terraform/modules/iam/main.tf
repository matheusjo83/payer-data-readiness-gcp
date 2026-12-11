# Identities, custom roles and bindings rendered from infra/iam/policy.json, the single source of
# truth checked offline by tools/iam/check_policy.py (ADR 0003, 0010). Only additive
# (non-authoritative) *_iam_member resources are used: this module never replaces a policy.

variable "policy_file" {
  type = string
}

variable "projects" {
  description = "Symbolic project key (control, campaign) -> project ID."
  type        = map(string)
}

variable "buckets" {
  description = "Symbolic bucket key -> bucket name (control buckets only)."
  type        = map(string)
}

variable "firestore_databases" {
  description = "Symbolic database key -> { project, name } (the lease database, ADR 0013)."
  type        = map(object({ project = string, name = string }))
  default     = {}
}

variable "artifact_repositories" {
  description = "Symbolic repository key -> { project, location, name }."
  type        = map(object({ project = string, location = string, name = string }))
}

variable "run_jobs" {
  description = "Symbolic job key -> { project, location, name }."
  type        = map(object({ project = string, location = string, name = string }))
}

locals {
  policy = jsondecode(file(var.policy_file))
  sas    = local.policy.service_accounts

  bindings = { for i, b in local.policy.bindings : format("%02d-%s-%s", i, b.member, replace(b.role, "/[^a-zA-Z0-9]/", "-")) => b }

  member = { for k, b in local.bindings : k => (
    startswith(b.member, "service-agent:campaign-run")
    ? "serviceAccount:service-${data.google_project.campaign.number}@serverless-robot-prod.iam.gserviceaccount.com"
    : "serviceAccount:${google_service_account.this[b.member].email}"
  ) }

  role = { for k, b in local.bindings : k => (
    startswith(b.role, "custom:") ? google_project_iam_custom_role.this[trimprefix(b.role, "custom:")].id : b.role
  ) }

  by_type = { for t in ["project", "bucket", "service_account", "artifact_repository", "run_job", "firestore_database"] :
    t => { for k, b in local.bindings : k => b if b.scope.type == t }
  }
}

data "google_project" "campaign" {
  project_id = var.projects["campaign"]
}

resource "google_service_account" "this" {
  for_each     = local.sas
  project      = var.projects[each.value.project]
  account_id   = each.key
  display_name = each.key
  description  = "${each.value.kind}: ${each.value.purpose}"
}

resource "google_project_iam_custom_role" "this" {
  for_each    = local.policy.custom_roles
  project     = var.projects[each.value.project]
  role_id     = each.key
  title       = each.value.title
  permissions = each.value.permissions
  stage       = "GA"
}

resource "google_project_iam_member" "this" {
  for_each = local.by_type["project"]
  project  = var.projects[each.value.scope.project]
  role     = local.role[each.key]
  member   = local.member[each.key]
}

# A project binding conditioned on the database name: the role reaches that database only
# (G-08: the same condition shape, measured).
resource "google_project_iam_member" "firestore" {
  for_each = local.by_type["firestore_database"]
  project  = var.projects[each.value.scope.project]
  role     = local.role[each.key]
  member   = local.member[each.key]
  condition {
    title      = "lease-database-${each.value.scope.database}"
    expression = "resource.name.startsWith(\"projects/${var.projects[each.value.scope.project]}/databases/${var.firestore_databases[each.value.scope.database].name}\")"
  }
}

resource "google_storage_bucket_iam_member" "this" {
  for_each = local.by_type["bucket"]
  bucket   = var.buckets[each.value.scope.bucket]
  role     = local.role[each.key]
  member   = local.member[each.key]

  dynamic "condition" {
    for_each = try(each.value.prefixes, null) == null ? [] : [each.value.prefixes]
    content {
      title       = "prefixes ${join(" ", condition.value)}"
      description = "Object-name prefix condition from infra/iam/policy.json"
      expression = join(" || ", [for p in condition.value :
      "resource.name.startsWith(\"projects/_/buckets/${var.buckets[each.value.scope.bucket]}/objects/${p}\")"])
    }
  }
}

resource "google_service_account_iam_member" "this" {
  for_each           = local.by_type["service_account"]
  service_account_id = google_service_account.this[each.value.scope.service_account].name
  role               = local.role[each.key]
  member             = local.member[each.key]
}

resource "google_artifact_registry_repository_iam_member" "this" {
  for_each   = local.by_type["artifact_repository"]
  project    = var.artifact_repositories[each.value.scope.repository].project
  location   = var.artifact_repositories[each.value.scope.repository].location
  repository = var.artifact_repositories[each.value.scope.repository].name
  role       = local.role[each.key]
  member     = local.member[each.key]
}

resource "google_cloud_run_v2_job_iam_member" "this" {
  for_each = local.by_type["run_job"]
  project  = var.run_jobs[each.value.scope.job].project
  location = var.run_jobs[each.value.scope.job].location
  name     = var.run_jobs[each.value.scope.job].name
  role     = local.role[each.key]
  member   = local.member[each.key]
}

output "service_account_emails" {
  value = { for k, sa in google_service_account.this : k => sa.email }
}

output "service_account_names" {
  value = { for k, sa in google_service_account.this : k => sa.name }
}

output "binding_count" {
  value = length(local.bindings)
}

output "posture" {
  value = {
    project_roles            = [for b in google_project_iam_member.this : b.role]
    bucket_bindings          = length(google_storage_bucket_iam_member.this)
    unconditioned_bucket     = length([for b in google_storage_bucket_iam_member.this : b if length(b.condition) == 0])
    bucket_conditions        = [for b in google_storage_bucket_iam_member.this : one(b.condition[*].expression) if length(b.condition) > 0]
    service_account_bindings = [for b in google_service_account_iam_member.this : b.role]
    custom_roles             = length(google_project_iam_custom_role.this)
    firestore_bindings       = length(google_project_iam_member.firestore)
    firestore_conditions     = [for b in google_project_iam_member.firestore : one(b.condition[*].expression)]
    members                  = distinct(concat([for b in google_project_iam_member.this : b.member], [for b in google_storage_bucket_iam_member.this : b.member]))
  }
}
