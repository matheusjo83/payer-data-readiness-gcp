# Offline tests of the campaign root with a mocked provider (level S: they show what the
# configuration asks for, never what Google Cloud does). Run with the profile:
#   terraform test -var-file=../../profiles/c1-smoke.tfvars

mock_provider "google" {
  mock_resource "google_compute_network" {
    defaults = {
      id        = "projects/pdr-campaign-test/global/networks/pdr-c1-test"
      self_link = "https://www.googleapis.com/compute/v1/projects/pdr-campaign-test/global/networks/pdr-c1-test"
    }
  }
  mock_resource "google_compute_subnetwork" {
    defaults = {
      id = "projects/pdr-campaign-test/regions/us-central1/subnetworks/pdr-c1-test-us-central1"
    }
  }
  mock_resource "google_sql_database_instance" {
    defaults = {
      private_ip_address = "10.20.0.3"
      connection_name    = "pdr-campaign-test.example.invalid"
    }
  }
}
mock_provider "random" {}

variables {
  project_id    = "pdr-campaign-test"
  deployment_id = "c1-test"
  expires_at    = 1765497600
  runtime_service_accounts = {
    job      = "pdr-job-runtime@pdr-campaign-test.example.invalid"
    api      = "pdr-api-runtime@pdr-campaign-test.example.invalid"
    workflow = "pdr-workflow-runtime@pdr-campaign-test.example.invalid"
  }
  images = {
    pipeline = "example.invalid/pdr/pipeline@sha256:0000000000000000000000000000000000000000000000000000000000000001"
    hapi     = "example.invalid/pdr/hapi@sha256:0000000000000000000000000000000000000000000000000000000000000002"
    gateway  = "example.invalid/pdr/gateway@sha256:0000000000000000000000000000000000000000000000000000000000000003"
    auth     = "example.invalid/pdr/auth@sha256:0000000000000000000000000000000000000000000000000000000000000004"
  }
}

run "databases_are_private_pg16_without_backups" {
  assert {
    condition     = module.legacy_db.posture.database_version == "POSTGRES_16" && module.catalog_db.posture.database_version == "POSTGRES_16"
    error_message = "Both databases must be PostgreSQL 16."
  }
  assert {
    condition     = !module.legacy_db.posture.ipv4_enabled && !module.catalog_db.posture.ipv4_enabled
    error_message = "Cloud SQL must have no public IPv4 (no organization constraint backs this, ADR 0010)."
  }
  assert {
    condition = alltrue([for p in [module.legacy_db.posture, module.catalog_db.posture] :
    !p.backups_enabled && !p.deletion_protection && !p.disk_autoresize && p.ssl_mode == "ENCRYPTED_ONLY"])
    error_message = "Campaign instances: no backups, no deletion protection, no disk autoresize, TLS only."
  }
  assert {
    condition     = module.legacy_db.posture.flags["cloudsql.logical_decoding"] == "on"
    error_message = "Logical decoding must be on for the legacy CDC source (S-02)."
  }
  assert {
    condition     = !contains(keys(module.catalog_db.posture.flags), "cloudsql.logical_decoding")
    error_message = "Catalog WAL stays out of logical decoding (ADR 0004)."
  }
  assert {
    condition     = module.legacy_db.posture.edition == "ENTERPRISE" && module.legacy_db.posture.availability_type == "ZONAL"
    error_message = "Enterprise zonal instances only (cost model)."
  }
}

run "jobs_use_explicit_runtime_sa_and_private_egress" {
  assert {
    condition     = length(module.pipeline_job) == length(var.pipeline.steps)
    error_message = "One job per pipeline step."
  }
  assert {
    condition     = alltrue([for s in var.pipeline.steps : module.pipeline_job[s].posture.service_account == var.runtime_service_accounts.job])
    error_message = "Every job runs as the job runtime SA."
  }
  assert {
    condition     = alltrue([for s in var.pipeline.steps : module.pipeline_job[s].posture.egress == "PRIVATE_RANGES_ONLY"])
    error_message = "Direct VPC egress must be private-ranges-only (ADR 0006)."
  }
  assert {
    condition = alltrue([for s in var.pipeline.steps :
    module.pipeline_job[s].posture.labels["pdr_deployment_id"] == var.deployment_id && module.pipeline_job[s].posture.labels["pdr_expires_at"] == tostring(var.expires_at)])
    error_message = "Every job carries the deployment and expiry labels."
  }
  assert {
    condition     = alltrue([for s in var.pipeline.steps : !module.pipeline_job[s].posture.deletion_protection && module.pipeline_job[s].posture.max_retries <= 2])
    error_message = "Jobs are deletable by the cleanup and retry at most twice."
  }
}

run "api_service_is_internal_single_instance" {
  assert {
    condition     = module.api.posture.ingress == "INGRESS_TRAFFIC_INTERNAL_ONLY"
    error_message = "API ingress must be internal."
  }
  assert {
    condition     = module.api.posture.min_instances == 1 && module.api.posture.max_instances == 1
    error_message = "min = max = 1 for equivalence and cost."
  }
  assert {
    condition     = module.api.posture.service_account == var.runtime_service_accounts.api && module.api.posture.cpu_always
    error_message = "API runs as the API runtime SA with instance-based billing."
  }
  assert {
    condition     = length(module.api.posture.containers) == 4 && module.api.posture.exposed_ports == [8080]
    error_message = "Four sidecars; only the gateway exposes a port."
  }
}

run "lakehouse_bucket_is_private" {
  assert {
    condition     = module.lakehouse.posture.public_access_prevention == "enforced" && module.lakehouse.posture.uniform_access
    error_message = "Public access prevention and uniform access are mandatory."
  }
  assert {
    condition     = upper(module.lakehouse.posture.location) == "US-CENTRAL1" && module.lakehouse.posture.force_destroy
    error_message = "Lakehouse in us-central1, destroyable with the campaign."
  }
}

run "no_control_vm_when_disabled" {
  variables {
    control_vm = { enabled = false, machine_type = "e2-standard-4", external_ip = false, max_run_hours = 4 }
  }
  assert {
    condition     = length(module.control_vm) == 0
    error_message = "The G-A VM exists only when the profile enables it (control-g-a)."
  }
}

run "control_vm_has_no_external_ip_and_a_max_run_duration" {
  variables {
    control_vm = { enabled = true, machine_type = "e2-standard-4", external_ip = false, max_run_hours = 4 }
  }
  assert {
    condition     = module.control_vm[0].posture.external_ips == 0
    error_message = "No external IP unless Q-14 decides otherwise."
  }
  assert {
    condition     = module.control_vm[0].posture.max_run_seconds == 14400 && module.control_vm[0].posture.termination_action == "DELETE"
    error_message = "The VM deletes itself after max_run_hours."
  }
  assert {
    condition     = module.control_vm[0].posture.oslogin == "TRUE" && module.control_vm[0].posture.project_ssh_blocked == "true" && module.control_vm[0].posture.secure_boot
    error_message = "OS Login, no project SSH keys, Shielded VM."
  }
}

run "rejects_another_region" {
  command = plan
  variables {
    region = "us-east1"
  }
  expect_failures = [var.region]
}

run "rejects_images_by_tag" {
  command = plan
  variables {
    images = { pipeline = "example.invalid/pdr/pipeline:latest", hapi = "h", gateway = "g", auth = "a" }
  }
  expect_failures = [var.images]
}

run "rejects_the_default_compute_service_account" {
  command = plan
  variables {
    runtime_service_accounts = {
      job      = format("%s-compute@%s", "0", "developer.example.invalid")
      api      = "pdr-api-runtime@pdr-campaign-test.example.invalid"
      workflow = "pdr-workflow-runtime@pdr-campaign-test.example.invalid"
    }
  }
  expect_failures = [var.runtime_service_accounts]
}

run "rejects_a_bad_deployment_id" {
  command = plan
  variables {
    deployment_id = "C1_Bad"
  }
  expect_failures = [var.deployment_id]
}
