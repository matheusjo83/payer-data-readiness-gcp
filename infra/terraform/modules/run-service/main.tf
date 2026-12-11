# The API stack as one Cloud Run service with sidecars (ADR 0001, spike S-03): internal ingress
# only, one instance (min = max = 1) with instance-based billing, explicit runtime SA, images by
# digest, start-up order through container dependencies and probes.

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

variable "service_account" {
  type = string
  validation {
    condition     = length(var.service_account) > 0 && !can(regex("-compute@developer\\.", var.service_account))
    error_message = "An explicit runtime service account is required; the default compute SA is refused."
  }
}

variable "ingress_container" {
  description = "Name of the container that receives requests (exactly one container exposes a port)."
  type        = string
}

variable "containers" {
  description = "Sidecar containers by name."
  type = map(object({
    image       = string
    cpu         = string
    memory      = string
    port        = optional(number)
    depends_on  = optional(list(string), [])
    health_path = optional(string)
    env         = optional(map(string), {})
    secret_env  = optional(map(string), {})
  }))
  validation {
    condition     = alltrue([for c in values(var.containers) : can(regex("@sha256:[0-9a-f]{64}$", c.image))])
    error_message = "Images are referenced by digest only."
  }
}

variable "network" {
  type = string
}

variable "subnetwork" {
  type = string
}

variable "request_timeout_s" {
  type    = number
  default = 900
}

variable "labels" {
  type = map(string)
}

resource "google_cloud_run_v2_service" "this" {
  project             = var.project_id
  name                = var.name
  location            = var.region
  labels              = var.labels
  ingress             = "INGRESS_TRAFFIC_INTERNAL_ONLY"
  deletion_protection = false

  template {
    labels                = var.labels
    service_account       = var.service_account
    timeout               = "${var.request_timeout_s}s"
    execution_environment = "EXECUTION_ENVIRONMENT_GEN2"

    scaling {
      min_instance_count = 1
      max_instance_count = 1
    }

    vpc_access {
      egress = "PRIVATE_RANGES_ONLY"
      network_interfaces {
        network    = var.network
        subnetwork = var.subnetwork
      }
    }

    dynamic "containers" {
      for_each = var.containers
      content {
        name       = containers.key
        image      = containers.value.image
        depends_on = containers.value.depends_on

        dynamic "ports" {
          for_each = containers.key == var.ingress_container ? [containers.value.port] : []
          content {
            container_port = ports.value
          }
        }

        resources {
          cpu_idle          = false
          startup_cpu_boost = true
          limits = {
            cpu    = containers.value.cpu
            memory = containers.value.memory
          }
        }

        dynamic "startup_probe" {
          for_each = containers.value.health_path == null ? [] : [containers.value]
          content {
            initial_delay_seconds = 10
            period_seconds        = 10
            failure_threshold     = 30
            timeout_seconds       = 5
            http_get {
              path = startup_probe.value.health_path
              port = startup_probe.value.port
            }
          }
        }

        dynamic "env" {
          for_each = containers.value.env
          content {
            name  = env.key
            value = env.value
          }
        }

        dynamic "env" {
          for_each = containers.value.secret_env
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
      }
    }
  }
}

output "name" {
  value = google_cloud_run_v2_service.this.name
}

output "uri" {
  value = google_cloud_run_v2_service.this.uri
}

output "posture" {
  value = {
    ingress             = google_cloud_run_v2_service.this.ingress
    service_account     = google_cloud_run_v2_service.this.template[0].service_account
    min_instances       = google_cloud_run_v2_service.this.template[0].scaling[0].min_instance_count
    max_instances       = google_cloud_run_v2_service.this.template[0].scaling[0].max_instance_count
    egress              = google_cloud_run_v2_service.this.template[0].vpc_access[0].egress
    containers          = [for c in google_cloud_run_v2_service.this.template[0].containers : c.name]
    images              = [for c in google_cloud_run_v2_service.this.template[0].containers : c.image]
    exposed_ports       = flatten([for c in google_cloud_run_v2_service.this.template[0].containers : [for p in c.ports : p.container_port]])
    cpu_always          = alltrue([for c in google_cloud_run_v2_service.this.template[0].containers : c.resources[0].cpu_idle == false])
    deletion_protection = google_cloud_run_v2_service.this.deletion_protection
    labels              = google_cloud_run_v2_service.this.labels
  }
}
