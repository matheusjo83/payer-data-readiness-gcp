# Guardrails root (doc 10 §5): identities, custom roles and bindings from infra/iam/policy.json,
# the WIF pool and provider, the image registry and the watchdog. Applied by the owner (gates
# G-07, G-08); never destroyable by campaign workflows.

terraform {
  required_version = "= 1.17.3"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "= 8.12.0"
    }
  }
  backend "gcs" {}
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

variable "github_owner_id" {
  description = "Numeric GitHub owner ID (never the name: names can be re-registered)."
  type        = string
  validation {
    condition     = can(regex("^[0-9]+$", var.github_owner_id))
    error_message = "Use the numeric owner ID."
  }
}

variable "github_repository_id" {
  description = "Numeric GitHub repository ID (never the name)."
  type        = string
  validation {
    condition     = can(regex("^[0-9]+$", var.github_repository_id))
    error_message = "Use the numeric repository ID."
  }
}

variable "github_repository" {
  type = string
}

variable "watchdog_image" {
  type = string
}

variable "watchdog_mode" {
  type    = string
  default = "dry-run"
}

variable "watchdog_act_authorization" {
  description = "Approval record ID for act mode (gate G-11); empty keeps the watchdog in dry-run."
  type        = string
  default     = ""
  validation {
    condition     = var.watchdog_mode == "dry-run" || length(var.watchdog_act_authorization) > 0
    error_message = "Act mode needs a named authorization record (gate G-11)."
  }
}

variable "policy_file" {
  type    = string
  default = null
}

locals {
  policy_file = coalesce(var.policy_file, "${path.root}/../../../iam/policy.json")
  labels = {
    pdr_project    = "payer-data-readiness"
    pdr_component  = "guardrails"
    pdr_managed_by = "terraform-guardrails"
  }
}

module "registry" {
  source        = "../../modules/registry"
  project_id    = var.control_project_id
  region        = var.region
  repository_id = "pdr-images"
  labels        = local.labels
}

module "iam" {
  source      = "../../modules/iam"
  policy_file = local.policy_file
  projects    = { control = var.control_project_id, campaign = var.campaign_project_id }
  buckets     = { state = var.state_bucket, evidence = var.evidence_bucket, genesis = var.genesis_bucket }
  firestore_databases = {
    leases = { project = var.control_project_id, name = var.lease_database }
  }
  artifact_repositories = {
    images = { project = var.control_project_id, location = var.region, name = "pdr-images" }
  }
  run_jobs = {
    watchdog = { project = var.control_project_id, location = var.region, name = module.watchdog.job_name }
  }
  depends_on = [module.registry]
}

module "wif" {
  source                = "../../modules/wif"
  project_id            = var.control_project_id
  policy_file           = local.policy_file
  github_owner_id       = var.github_owner_id
  github_repository_id  = var.github_repository_id
  github_repository     = var.github_repository
  service_account_names = module.iam.service_account_names
}

variable "watchdog_hard_max_age_h" {
  description = "Hard age cap for billable campaign resources (rule 2, doc 11 §2). 6 h keeps C1 within USD 5 on the forged-registry path (cost scenario c1_age_cap_path); a longer campaign needs the owner to raise it here first."
  type        = number
  default     = 6
  validation {
    condition     = var.watchdog_hard_max_age_h >= 1 && var.watchdog_hard_max_age_h <= 24
    error_message = "Hard age cap between 1 and 24 hours."
  }
}

variable "watchdog_campaign_max_age_h" {
  description = "Per-campaign caps (A-06: C1 at most 5 h, profile guardrails-c1.tfvars). Unknown or missing campaign labels get the strictest configured cap. Empty: the global cap only."
  type        = map(number)
  default     = {}
  validation {
    condition     = alltrue([for k, v in var.watchdog_campaign_max_age_h : v >= 1 && v <= var.watchdog_hard_max_age_h])
    error_message = "Each campaign cap between 1 h and the global cap."
  }
}

module "watchdog" {
  source                    = "../../modules/watchdog"
  project_id                = var.control_project_id
  region                    = var.region
  image                     = var.watchdog_image
  service_account           = module.iam.service_account_emails["pdr-watchdog"]
  scheduler_service_account = module.iam.service_account_emails["pdr-scheduler"]
  mode                      = var.watchdog_mode
  act_authorization         = var.watchdog_act_authorization
  hard_max_age_h            = var.watchdog_hard_max_age_h
  campaign_max_age_h        = var.watchdog_campaign_max_age_h
  labels                    = local.labels
  env = {
    PDR_STATE_BUCKET     = var.state_bucket
    PDR_GENESIS_BUCKET   = var.genesis_bucket
    PDR_LEASE_DATABASE   = var.lease_database
    PDR_CAMPAIGN_PROJECT = var.campaign_project_id
    PDR_REGION           = var.region
  }
}

output "service_account_emails" {
  value = module.iam.service_account_emails
}

output "wif_attribute_condition" {
  value = module.wif.attribute_condition
}

output "wif_provider_name" {
  value = module.wif.provider_name
}
