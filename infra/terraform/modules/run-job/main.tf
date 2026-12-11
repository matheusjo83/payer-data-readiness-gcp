# One Cloud Run Job per pipeline step (ADR 0001): explicit runtime service account (never the
# default compute SA, ADR 0010), image by digest, Direct VPC egress to private ranges only
# (ADR 0006), bounded timeout and retries, in-memory scratch volume with a size limit (RG-04).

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

variable "name" {
  type = string
}

variable "image" {
  description = "Image reference pinned by digest."
  type        = string
  validation {
    condition     = can(regex("@sha256:[0-9a-f]{64}$", var.image))
    error_message = "Images are referenced by digest only (doc 03 §4.8)."
  }
}

variable "args" {
  type    = list(string)
  default = []
}

variable "env" {
  type    = map(string)
  default = {}
}

variable "secret_env" {
  description = "Environment variable -> Secret Manager secret id (latest version)."
  type        = map(string)
  default     = {}
}

variable "service_account" {
  description = "Runtime service account e-mail (required: the default compute SA is never used)."
  type        = string
  validation {
    condition     = length(var.service_account) > 0 && !can(regex("-compute@developer\\.", var.service_account))
    error_message = "An explicit runtime service account is required; the default compute SA is refused."
  }
}

variable "cpu" {
  type = string
}

variable "memory" {
  type = string
}

variable "timeout_s" {
  type = number
  validation {
    condition     = var.timeout_s > 0 && var.timeout_s <= 14400
    error_message = "Step timeout between 1 s and 4 h (campaign TTL bound)."
  }
}

variable "max_retries" {
  type    = number
  default = 1
  validation {
    condition     = var.max_retries >= 0 && var.max_retries <= 2
    error_message = "At most two retries per task."
  }
}

variable "network" {
  type = string
}

variable "subnetwork" {
  type = string
}

variable "scratch_size" {
  description = "In-memory scratch volume size limit (counts against the task's memory)."
  type        = string
  default     = "2Gi"
}

variable "labels" {
  type = map(string)
}

resource "google_cloud_run_v2_job" "this" {
  project             = var.project_id
  name                = var.name
  location            = var.region
  labels              = var.labels
  deletion_protection = false

  template {
    labels      = var.labels
    task_count  = 1
    parallelism = 1

    template {
      service_account = var.service_account
      timeout         = "${var.timeout_s}s"
      max_retries     = var.max_retries

      containers {
        image = var.image
        args  = var.args

        resources {
          limits = {
            cpu    = var.cpu
            memory = var.memory
          }
        }

        dynamic "env" {
          for_each = var.env
          content {
            name  = env.key
            value = env.value
          }
        }

        dynamic "env" {
          for_each = var.secret_env
          content {
            name = env.key
            value_source {
              secret_key_ref {
                secret  = env.value
                version = "latest"
              }
            }
          }
        }

        volume_mounts {
          name       = "scratch"
          mount_path = "/scratch"
        }
      }

      volumes {
        name = "scratch"
        empty_dir {
          medium     = "MEMORY"
          size_limit = var.scratch_size
        }
      }

      vpc_access {
        egress = "PRIVATE_RANGES_ONLY"
        network_interfaces {
          network    = var.network
          subnetwork = var.subnetwork
        }
      }
    }
  }
}

output "name" {
  value = google_cloud_run_v2_job.this.name
}

output "id" {
  value = google_cloud_run_v2_job.this.id
}

output "posture" {
  value = {
    service_account     = google_cloud_run_v2_job.this.template[0].template[0].service_account
    egress              = google_cloud_run_v2_job.this.template[0].template[0].vpc_access[0].egress
    image               = google_cloud_run_v2_job.this.template[0].template[0].containers[0].image
    timeout             = google_cloud_run_v2_job.this.template[0].template[0].timeout
    max_retries         = google_cloud_run_v2_job.this.template[0].template[0].max_retries
    deletion_protection = google_cloud_run_v2_job.this.deletion_protection
    location            = google_cloud_run_v2_job.this.location
    labels              = google_cloud_run_v2_job.this.labels
  }
}
