# Secret Manager secrets with user-managed replication in the approved region only.
# Secret values pass through Terraform state [H] (RG-25).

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

variable "secrets" {
  type      = map(string)
  sensitive = true
}

variable "labels" {
  type = map(string)
}

resource "google_secret_manager_secret" "this" {
  for_each  = nonsensitive(toset(keys(var.secrets)))
  project   = var.project_id
  secret_id = each.value
  labels    = var.labels

  replication {
    user_managed {
      replicas {
        location = var.region
      }
    }
  }
}

resource "google_secret_manager_secret_version" "this" {
  for_each    = nonsensitive(toset(keys(var.secrets)))
  secret      = google_secret_manager_secret.this[each.value].id
  secret_data = var.secrets[each.value]
}

output "ids" {
  value = { for k, s in google_secret_manager_secret.this : k => s.secret_id }
}
