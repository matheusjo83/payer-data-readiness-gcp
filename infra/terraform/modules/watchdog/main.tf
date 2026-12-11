# GCP-side watchdog (ADR 0008, doc 11 §2): a Cloud Run Job in the control project triggered by
# Cloud Scheduler with its own caller identity; no GitHub dependency. Mode is dry-run unless an
# authorization record (gate G-11) is named.

variable "project_id" {
  type = string
}

variable "region" {
  type = string
  validation {
    condition     = var.region == "us-central1"
    error_message = "Only us-central1 is approved (Q-02)."
  }
}

variable "image" {
  type = string
  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.image))
    error_message = "Images are referenced by digest only."
  }
}

variable "service_account" {
  description = "pdr-watchdog e-mail."
  type        = string
}

variable "scheduler_service_account" {
  description = "pdr-scheduler e-mail (the only identity allowed to trigger the job)."
  type        = string
}

variable "mode" {
  type    = string
  default = "dry-run"
  validation {
    condition     = contains(["dry-run", "act"], var.mode)
    error_message = "Mode is dry-run or act."
  }
}

variable "act_authorization" {
  description = "Approval record ID (docs/05-approvals.md) required for act mode (gate G-11)."
  type        = string
  default     = ""
}

variable "schedule" {
  type    = string
  default = "0 * * * *"
}

variable "campaign_max_age_h" {
  description = "Per-campaign caps by the pdr_campaign label (A-06: c1 <= 5). A resource whose label is not a key gets the strictest cap; never above hard_max_age_h."
  type        = map(number)
  default     = {}
  validation {
    condition     = alltrue([for k, v in var.campaign_max_age_h : v >= 1 && v <= var.hard_max_age_h])
    error_message = "Each campaign cap between 1 h and the global cap."
  }
}

variable "hard_max_age_h" {
  description = "Nothing billable may live in the campaign project longer than this (doc 11 §2)."
  type        = number
  default     = 6
  validation {
    condition     = var.hard_max_age_h > 0 && var.hard_max_age_h <= 24
    error_message = "Hard age cap between 1 and 24 hours."
  }
}

variable "env" {
  description = "Registry bucket, campaign project and region for the job."
  type        = map(string)
  default     = {}
}

variable "labels" {
  type = map(string)
}

check "act_needs_authorization" {
  assert {
    condition     = var.mode == "dry-run" || length(var.act_authorization) > 0
    error_message = "Act mode needs a named authorization record (gate G-11)."
  }
}

resource "google_cloud_run_v2_job" "this" {
  project             = var.project_id
  name                = "pdr-watchdog"
  location            = var.region
  labels              = var.labels
  deletion_protection = false

  lifecycle {
    precondition {
      condition     = var.mode == "dry-run" || length(var.act_authorization) > 0
      error_message = "Act mode needs a named authorization record (gate G-11)."
    }
  }

  template {
    labels     = var.labels
    task_count = 1

    template {
      service_account = var.service_account
      timeout         = "600s"
      max_retries     = 0

      containers {
        image = var.image
        resources {
          limits = {
            cpu    = "1"
            memory = "512Mi"
          }
        }
        env {
          name  = "PDR_WATCHDOG_MODE"
          value = var.mode
        }
        env {
          name  = "PDR_WATCHDOG_AUTHORIZATION"
          value = var.act_authorization
        }
        env {
          name  = "PDR_HARD_MAX_AGE_H"
          value = tostring(var.hard_max_age_h)
        }
        env {
          name  = "PDR_CAMPAIGN_MAX_AGE_H"
          value = jsonencode(var.campaign_max_age_h)
        }
        dynamic "env" {
          for_each = var.env
          content {
            name  = env.key
            value = env.value
          }
        }
      }
    }
  }
}

resource "google_cloud_scheduler_job" "this" {
  project          = var.project_id
  region           = var.region
  name             = "pdr-watchdog"
  schedule         = var.schedule
  time_zone        = "Etc/UTC"
  attempt_deadline = "180s"

  retry_config {
    retry_count = 1
  }

  http_target {
    http_method = "POST"
    uri         = "https://run.googleapis.com/v2/${google_cloud_run_v2_job.this.id}:run"
    oauth_token {
      service_account_email = var.scheduler_service_account
    }
  }
}

output "job_name" {
  value = google_cloud_run_v2_job.this.name
}

output "scheduler_name" {
  value = google_cloud_scheduler_job.this.name
}

output "posture" {
  value = {
    mode               = one([for e in google_cloud_run_v2_job.this.template[0].template[0].containers[0].env : e.value if e.name == "PDR_WATCHDOG_MODE"])
    hard_max_age_h     = one([for e in google_cloud_run_v2_job.this.template[0].template[0].containers[0].env : e.value if e.name == "PDR_HARD_MAX_AGE_H"])
    campaign_max_age_h = jsondecode(one([for e in google_cloud_run_v2_job.this.template[0].template[0].containers[0].env : e.value if e.name == "PDR_CAMPAIGN_MAX_AGE_H"]))
    service_account    = google_cloud_run_v2_job.this.template[0].template[0].service_account
    scheduler_identity = google_cloud_scheduler_job.this.http_target[0].oauth_token[0].service_account_email
    schedule           = google_cloud_scheduler_job.this.schedule
    max_retries        = google_cloud_run_v2_job.this.template[0].template[0].max_retries
  }
}
