# Bootstrap root (doc 10 §5): applied only by the owner, locally, with their own login (gate
# G-05); never by a workflow. Creates the control buckets, enables the APIs of both projects,
# removes the automatic Editor grant of the default compute SA (ADR 0010) and, when a billing
# account is supplied, the alert-only budgets (they never cap spend, ADR 0012).
# Projects are created by the owner (G-04); "My First Project" is never used.

terraform {
  required_version = "= 1.17.3"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "= 8.12.0"
    }
  }
  # Local state first; migration to gs://<state>/bootstrap/ is gate G-06 (-backend-config).
}

provider "google" {
  region = var.region
}

variable "region" {
  type    = string
  default = "us-central1"
  validation {
    condition     = var.region == "us-central1"
    error_message = "Only us-central1 is approved (Q-02)."
  }
}

variable "control_project_id" {
  type = string
}

variable "campaign_project_id" {
  type = string
  validation {
    condition     = var.campaign_project_id != var.control_project_id
    error_message = "Control and campaign must be two different projects (Q-10)."
  }
}

variable "state_bucket" {
  type = string
}

variable "evidence_bucket" {
  type = string
}

variable "genesis_bucket" {
  description = "Dedicated create-only bucket of the lease genesis records (ADR 0013, A-09)."
  type        = string
}

variable "lease_database" {
  description = "Named Firestore database of the live leases (never (default))."
  type        = string
  default     = "pdr-leases"
  validation {
    condition     = var.lease_database != "(default)"
    error_message = "The lease database is a named database, never (default)."
  }
}

variable "budget_currency" {
  description = "Currency of the billing account (G-08: budgets in another currency are refused)."
  type        = string
  default     = "USD"
  validation {
    condition     = can(regex("^[A-Z]{3}$", var.budget_currency))
    error_message = "ISO 4217 code."
  }
}

variable "budget_rate" {
  description = "Units of budget_currency per USD, taken low (alerts fire no later than the USD figure). 1 for USD."
  type        = number
  default     = 1
  validation {
    condition     = var.budget_rate > 0
    error_message = "Positive rate."
  }
}

variable "billing_account_id" {
  description = "Optional; supplied at run time, never committed. Null skips the budgets."
  type        = string
  default     = null
  sensitive   = true
}

variable "budgets" {
  description = "Alert-only budgets (USD): amount and alert thresholds as fractions."
  type = map(object({
    amount     = number
    thresholds = list(number)
  }))
  default = {
    cumulative = { amount = 50, thresholds = [0.5, 0.8, 1.0] }
    c1         = { amount = 5, thresholds = [0.2, 0.4, 0.6, 1.0] }
  }
}

locals {
  labels = {
    pdr_project    = "payer-data-readiness"
    pdr_component  = "control-plane"
    pdr_managed_by = "terraform-bootstrap"
  }
  apis = {
    control = ["iam.googleapis.com", "iamcredentials.googleapis.com", "sts.googleapis.com",
      "storage.googleapis.com", "artifactregistry.googleapis.com", "run.googleapis.com",
      "cloudscheduler.googleapis.com", "logging.googleapis.com", "cloudresourcemanager.googleapis.com",
    "billingbudgets.googleapis.com", "serviceusage.googleapis.com", "firestore.googleapis.com"]
    campaign = ["iam.googleapis.com", "storage.googleapis.com", "run.googleapis.com", "sqladmin.googleapis.com",
      "compute.googleapis.com", "servicenetworking.googleapis.com", "secretmanager.googleapis.com",
      "workflows.googleapis.com", "logging.googleapis.com", "monitoring.googleapis.com",
    "cloudresourcemanager.googleapis.com", "serviceusage.googleapis.com"]
  }
  project_ids = { control = var.control_project_id, campaign = var.campaign_project_id }
  services    = merge([for p, list in local.apis : { for s in list : "${p}/${s}" => { project = local.project_ids[p], service = s } }]...)
}

resource "google_project_service" "this" {
  for_each                   = local.services
  project                    = each.value.project
  service                    = each.value.service
  disable_on_destroy         = false
  disable_dependent_services = false
}

module "state_bucket" {
  source               = "../../modules/gcs-bucket"
  project_id           = var.control_project_id
  name                 = var.state_bucket
  labels               = merge(local.labels, { pdr_bucket = "state" })
  versioning           = true
  soft_delete_seconds  = 604800
  noncurrent_days      = 30
  noncurrent_min_newer = 20
  force_destroy        = false
  depends_on           = [google_project_service.this]
}

module "evidence_bucket" {
  source              = "../../modules/gcs-bucket"
  project_id          = var.control_project_id
  name                = var.evidence_bucket
  labels              = merge(local.labels, { pdr_bucket = "evidence" })
  versioning          = true
  soft_delete_seconds = 604800
  retention_seconds   = 7776000
  force_destroy       = false
  depends_on          = [google_project_service.this]
}

# Genesis records of the hybrid lease (ADR 0013, A-09; doc 26): create-only for every automation
# identity (IAM), versioned, soft delete and an unlocked retention so even an admin deletion is
# deliberate. Tiny objects, two per deployment.
module "genesis_bucket" {
  source              = "../../modules/gcs-bucket"
  project_id          = var.control_project_id
  name                = var.genesis_bucket
  labels              = merge(local.labels, { pdr_bucket = "genesis" })
  versioning          = true
  soft_delete_seconds = 604800
  retention_seconds   = 7776000
  force_destroy       = false
  depends_on          = [google_project_service.this]
}

# Live leases: named database, delete protection on (removing it is an owner step of the definitive
# shutdown, 0.8-08), no point-in-time recovery (cost; recovery is admin_recover, doc 26 §3.4).
resource "google_firestore_database" "leases" {
  project                           = var.control_project_id
  name                              = var.lease_database
  location_id                       = var.region
  type                              = "FIRESTORE_NATIVE"
  delete_protection_state           = "DELETE_PROTECTION_ENABLED"
  deletion_policy                   = "DELETE"
  point_in_time_recovery_enablement = "POINT_IN_TIME_RECOVERY_DISABLED"
  depends_on                        = [google_project_service.this]
}

data "google_project" "this" {
  for_each   = local.project_ids
  project_id = each.value
}

# ADR 0010: no organization policy disables the automatic Editor grant, so it is removed here.
resource "google_project_iam_member_remove" "default_compute_editor" {
  for_each   = local.project_ids
  project    = each.value
  role       = "roles/editor"
  member     = format("serviceAccount:%s-compute@%s", data.google_project.this[each.key].number, "developer.gserviceaccount.com")
  depends_on = [google_project_service.this]
}

resource "google_billing_budget" "this" {
  for_each        = nonsensitive(var.billing_account_id == null) ? {} : var.budgets
  billing_account = var.billing_account_id
  display_name    = "pdr-gcp-${each.key}"

  budget_filter {
    projects               = [for p in data.google_project.this : "projects/${p.number}"]
    credit_types_treatment = "EXCLUDE_ALL_CREDITS"
  }

  amount {
    specified_amount {
      currency_code = var.budget_currency
      units         = tostring(floor(each.value.amount * var.budget_rate))
    }
  }

  dynamic "threshold_rules" {
    for_each = each.value.thresholds
    content {
      threshold_percent = threshold_rules.value
      spend_basis       = "CURRENT_SPEND"
    }
  }
}

output "state_bucket" {
  value = module.state_bucket.name
}

output "evidence_bucket" {
  value = module.evidence_bucket.name
}

output "genesis_bucket" {
  value = module.genesis_bucket.name
}

output "lease_database" {
  value = google_firestore_database.leases.name
}
