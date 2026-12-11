# Campaign root (doc 10 §5): every resource of one deployment, state under
# gs://<state>/campaigns/<deployment_id>/ (supplied with -backend-config). Applied by pdr-deploy
# and destroyed by pdr-cleanup (gates G-09, G-10). Nothing permanent belongs here (ADR 0003).

terraform {
  required_version = "= 1.17.3"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "= 8.12.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "= 3.9.1"
    }
  }
  backend "gcs" {}
}

provider "google" {
  project = var.project_id
  region  = var.region
}

variable "project_id" {
  description = "Campaign project ID (never the control project, never \"My First Project\")."
  type        = string
}

variable "region" {
  type    = string
  default = "us-central1"
  validation {
    condition     = var.region == "us-central1"
    error_message = "Only us-central1 is approved (Q-02)."
  }
}

variable "zone" {
  type    = string
  default = "us-central1-a"
}

variable "deployment_id" {
  type = string
  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{2,30}$", var.deployment_id))
    error_message = "deployment_id: lowercase, starts with a letter, 3-31 characters."
  }
}

variable "campaign" {
  description = "Campaign name (c1, s01, perf-1x, ...)."
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9-]{2,20}$", var.campaign))
    error_message = "campaign: lowercase letters, digits and hyphens."
  }
}

variable "expires_at" {
  description = "Epoch seconds after which the watchdog may act (registry TTL)."
  type        = number
}

variable "runtime_service_accounts" {
  description = "Runtime SA e-mails from the guardrails root: job, api, workflow."
  type        = object({ job = string, api = string, workflow = string })
  validation {
    condition = alltrue([for e in values(var.runtime_service_accounts) :
    length(e) > 0 && !can(regex("-compute@developer\\.", e))])
    error_message = "Explicit runtime service accounts are required; the default compute SA is refused (ADR 0010)."
  }
}

variable "images" {
  description = "Image references by digest: pipeline, hapi, gateway, auth."
  type        = map(string)
  validation {
    condition     = alltrue([for i in values(var.images) : can(regex("@sha256:[0-9a-f]{64}$", i))])
    error_message = "Images are referenced by digest only (doc 03 §4.8)."
  }
}

variable "legacy_db" {
  type = object({ vcpu = number, memory_mib = number, disk_gib = number })
}

variable "catalog_db" {
  type = object({ vcpu = number, memory_mib = number, disk_gib = number })
}

variable "pipeline" {
  description = "Pipeline job shape and steps (upstream make targets, in order)."
  type = object({
    cpu       = string
    memory    = string
    timeout_s = number
    steps     = list(string)
  })
}

variable "api" {
  description = "API stack sidecar sizes."
  type        = map(object({ cpu = string, memory = string }))
}

variable "control_vm" {
  description = "G-A control VM (off unless the profile enables it); external_ip is decision Q-14."
  type        = object({ enabled = bool, machine_type = string, external_ip = bool, max_run_hours = number })
  default     = { enabled = false, machine_type = "e2-standard-4", external_ip = false, max_run_hours = 4 }
}

locals {
  prefix = "pdr-${var.deployment_id}"
  labels = {
    pdr_project       = "payer-data-readiness"
    pdr_deployment_id = var.deployment_id
    pdr_campaign      = var.campaign
    pdr_expires_at    = tostring(var.expires_at)
    pdr_managed_by    = "terraform-campaign"
  }
  db_users = {
    legacy  = ["pdr_app", "pdr_replication"]
    catalog = ["pdr_catalog", "pdr_hapi"]
  }
}

module "network" {
  source     = "../../modules/network"
  project_id = var.project_id
  region     = var.region
  name       = local.prefix
}

module "legacy_db" {
  source          = "../../modules/cloudsql"
  project_id      = var.project_id
  region          = var.region
  name            = "${local.prefix}-legacy"
  vcpu            = var.legacy_db.vcpu
  memory_mib      = var.legacy_db.memory_mib
  disk_gib        = var.legacy_db.disk_gib
  private_network = module.network.network_id
  databases       = ["legacy"]
  users           = local.db_users.legacy
  labels          = merge(local.labels, { pdr_component = "legacy-db" })
  flags = {
    "cloudsql.logical_decoding" = "on"
    "max_slot_wal_keep_size"    = "1024"
  }
  depends_on = [module.network]
}

module "catalog_db" {
  source          = "../../modules/cloudsql"
  project_id      = var.project_id
  region          = var.region
  name            = "${local.prefix}-catalog"
  vcpu            = var.catalog_db.vcpu
  memory_mib      = var.catalog_db.memory_mib
  disk_gib        = var.catalog_db.disk_gib
  private_network = module.network.network_id
  databases       = ["lakehouse_catalog", "hapi_patient", "hapi_provider"]
  users           = local.db_users.catalog
  labels          = merge(local.labels, { pdr_component = "catalog-db" })
  depends_on      = [module.network]
}

module "lakehouse" {
  source        = "../../modules/gcs-bucket"
  project_id    = var.project_id
  name          = "${local.prefix}-lakehouse"
  labels        = merge(local.labels, { pdr_component = "lakehouse" })
  force_destroy = true
}

module "secrets" {
  source     = "../../modules/secrets"
  project_id = var.project_id
  region     = var.region
  labels     = local.labels
  secrets = merge(
    { for u, p in module.legacy_db.passwords : "${local.prefix}-legacy-${replace(u, "_", "-")}" => p },
    { for u, p in module.catalog_db.passwords : "${local.prefix}-catalog-${replace(u, "_", "-")}" => p },
  )
}

module "pipeline_job" {
  source          = "../../modules/run-job"
  for_each        = toset(var.pipeline.steps)
  project_id      = var.project_id
  region          = var.region
  name            = "${local.prefix}-${each.value}"
  image           = var.images["pipeline"]
  args            = ["pdr-step", each.value]
  service_account = var.runtime_service_accounts.job
  cpu             = var.pipeline.cpu
  memory          = var.pipeline.memory
  timeout_s       = var.pipeline.timeout_s
  network         = module.network.network_name
  subnetwork      = module.network.subnet_name
  labels          = merge(local.labels, { pdr_component = "pipeline", pdr_step = each.value })
  env = {
    PDR_DEPLOYMENT_ID = var.deployment_id
    PDR_LAKEHOUSE     = "gs://${module.lakehouse.name}"
    PDR_LEGACY_HOST   = module.legacy_db.private_ip
    PDR_CATALOG_HOST  = module.catalog_db.private_ip
  }
}

module "api" {
  source            = "../../modules/run-service"
  project_id        = var.project_id
  region            = var.region
  name              = "${local.prefix}-api"
  service_account   = var.runtime_service_accounts.api
  ingress_container = "gateway"
  network           = module.network.network_name
  subnetwork        = module.network.subnet_name
  labels            = merge(local.labels, { pdr_component = "api" })
  containers = {
    gateway       = { image = var.images["gateway"], cpu = var.api["gateway"].cpu, memory = var.api["gateway"].memory, port = 8080, depends_on = ["hapi-patient", "hapi-provider", "fhir-auth"], health_path = "/healthz" }
    hapi-patient  = { image = var.images["hapi"], cpu = var.api["hapi-patient"].cpu, memory = var.api["hapi-patient"].memory, env = { SERVER_PORT = "8081" } }
    hapi-provider = { image = var.images["hapi"], cpu = var.api["hapi-provider"].cpu, memory = var.api["hapi-provider"].memory, env = { SERVER_PORT = "8082" } }
    fhir-auth     = { image = var.images["auth"], cpu = var.api["fhir-auth"].cpu, memory = var.api["fhir-auth"].memory, env = { PORT = "8083" } }
  }
}

module "workflow" {
  source          = "../../modules/workflows"
  project_id      = var.project_id
  region          = var.region
  name            = "${local.prefix}-pipeline"
  service_account = var.runtime_service_accounts.workflow
  source_file     = "${path.root}/../../../workflows/pipeline.yaml"
  labels          = local.labels
  env = {
    PDR_PROJECT = var.project_id
    PDR_REGION  = var.region
    PDR_STEPS   = join(",", [for s in var.pipeline.steps : module.pipeline_job[s].name])
  }
}

module "control_vm" {
  source          = "../../modules/compute-vm"
  count           = var.control_vm.enabled ? 1 : 0
  project_id      = var.project_id
  zone            = var.zone
  name            = "${local.prefix}-control"
  machine_type    = var.control_vm.machine_type
  external_ip     = var.control_vm.external_ip
  max_run_hours   = var.control_vm.max_run_hours
  subnetwork      = module.network.subnet_id
  service_account = var.runtime_service_accounts.job
  labels          = merge(local.labels, { pdr_component = "control-g-a" })
}

output "labels" {
  value = local.labels
}

output "pipeline_jobs" {
  value = { for s, j in module.pipeline_job : s => j.name }
}
