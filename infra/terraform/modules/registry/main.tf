# Artifact Registry Docker repository in the control project: immutable tags, images used by
# digest only; the cleanup policy stays in dry-run (deleting images would break reproducibility).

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

variable "repository_id" {
  type = string
}

variable "labels" {
  type = map(string)
}

resource "google_artifact_registry_repository" "this" {
  # checkov:skip=CKV_GCP_84:Google-managed encryption by design (doc 03 §4.6)
  project                = var.project_id
  location               = var.region
  repository_id          = var.repository_id
  format                 = "DOCKER"
  labels                 = var.labels
  cleanup_policy_dry_run = true

  docker_config {
    immutable_tags = true
  }

  cleanup_policies {
    id     = "delete-untagged-after-30d"
    action = "DELETE"
    condition {
      tag_state  = "UNTAGGED"
      older_than = "2592000s"
    }
  }
}

output "name" {
  value = google_artifact_registry_repository.this.name
}

output "id" {
  value = google_artifact_registry_repository.this.id
}
