# G-A experimental control (ADR 0001): one Compute Engine VM running upstream Compose at 1x.
# No external IP unless decision Q-14 allows it; OS Login, no project SSH keys, Shielded VM;
# a maximum run duration deletes the VM even if every other control fails.

variable "project_id" {
  type = string
}

variable "zone" {
  type = string
  validation {
    condition     = startswith(var.zone, "us-central1-")
    error_message = "Only us-central1 zones are approved (Q-02)."
  }
}

variable "name" {
  type = string
}

variable "machine_type" {
  type    = string
  default = "e2-standard-4"
}

variable "disk_gib" {
  type    = number
  default = 50
}

variable "subnetwork" {
  type = string
}

variable "service_account" {
  type = string
  validation {
    condition     = length(var.service_account) > 0 && !can(regex("-compute@developer\\.", var.service_account))
    error_message = "An explicit runtime service account is required; the default compute SA is refused."
  }
}

variable "external_ip" {
  description = "Q-14 exception: an ephemeral external IP for egress. Off unless the owner decides."
  type        = bool
  default     = false
}

variable "max_run_hours" {
  type    = number
  default = 4
  validation {
    condition     = var.max_run_hours > 0 && var.max_run_hours <= 8
    error_message = "Between 1 and 8 hours."
  }
}

variable "labels" {
  type = map(string)
}

resource "google_compute_instance" "this" {
  # checkov:skip=CKV_GCP_40:access_config exists only when var.external_ip is true (decision Q-14); default and tests: none
  # checkov:skip=CKV_GCP_38:Google-managed encryption by design (doc 03 §4.6): no customer keys to lose or wait on
  project             = var.project_id
  zone                = var.zone
  name                = var.name
  machine_type        = var.machine_type
  labels              = var.labels
  deletion_protection = false

  boot_disk {
    auto_delete = true
    initialize_params {
      image  = "debian-cloud/debian-12"
      size   = var.disk_gib
      type   = "pd-balanced"
      labels = var.labels
    }
  }

  network_interface {
    subnetwork = var.subnetwork
    dynamic "access_config" {
      for_each = var.external_ip ? [1] : []
      content {
        network_tier = "STANDARD"
      }
    }
  }

  service_account {
    email  = var.service_account
    scopes = ["cloud-platform"]
  }

  metadata = {
    block-project-ssh-keys = "true"
    enable-oslogin         = "TRUE"
  }

  shielded_instance_config {
    enable_secure_boot          = true
    enable_vtpm                 = true
    enable_integrity_monitoring = true
  }

  scheduling {
    provisioning_model          = "STANDARD"
    instance_termination_action = "DELETE"
    max_run_duration {
      seconds = var.max_run_hours * 3600
    }
  }
}

output "name" {
  value = google_compute_instance.this.name
}

output "posture" {
  value = {
    external_ips        = length(google_compute_instance.this.network_interface[0].access_config)
    max_run_seconds     = google_compute_instance.this.scheduling[0].max_run_duration[0].seconds
    termination_action  = google_compute_instance.this.scheduling[0].instance_termination_action
    oslogin             = google_compute_instance.this.metadata["enable-oslogin"]
    project_ssh_blocked = google_compute_instance.this.metadata["block-project-ssh-keys"]
    secure_boot         = google_compute_instance.this.shielded_instance_config[0].enable_secure_boot
    service_account     = google_compute_instance.this.service_account[0].email
  }
}
