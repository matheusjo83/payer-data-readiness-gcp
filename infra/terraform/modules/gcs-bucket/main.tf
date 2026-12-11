# A Cloud Storage bucket with the settings no organization policy can enforce here (ADR 0010):
# uniform bucket-level access and public access prevention are always on.

variable "project_id" {
  type = string
}

variable "name" {
  type = string
}

variable "location" {
  type    = string
  default = "us-central1"
  validation {
    condition     = var.location == "us-central1"
    error_message = "Only us-central1 is approved (Q-02); an exception needs a documented decision."
  }
}

variable "labels" {
  type = map(string)
}

variable "versioning" {
  type    = bool
  default = false
}

variable "soft_delete_seconds" {
  description = "0 disables soft delete; otherwise at least 7 days (604800) [D]."
  type        = number
  default     = 0
  validation {
    condition     = var.soft_delete_seconds == 0 || var.soft_delete_seconds >= 604800
    error_message = "Soft delete is 0 (off) or at least 604800 seconds."
  }
}

variable "retention_seconds" {
  description = "Unlocked retention policy; null for none. Never locked here (locking is irreversible and needs a decision)."
  type        = number
  default     = null
}

variable "noncurrent_days" {
  description = "Delete noncurrent versions after this many days (bounds the cost of versioning); null to keep."
  type        = number
  default     = null
}

variable "noncurrent_min_newer" {
  description = "With noncurrent_days: delete a noncurrent version only if at least this many newer versions exist, so the last version of a deleted object is never purged (lease history, doc 23). Null: age only."
  type        = number
  default     = null
}

variable "force_destroy" {
  description = "Only campaign buckets set this; control buckets never do."
  type        = bool
  default     = false
}

resource "google_storage_bucket" "this" {
  # checkov:skip=CKV_GCP_62:Usage logs to another bucket add cost and a bucket to clean; Cloud Audit Logs are the audit source (doc 09 §4)
  # checkov:skip=CKV_GCP_78:Versioning is a per-bucket input: on for state and evidence (tested), off for the ephemeral lakehouse
  project                     = var.project_id
  name                        = var.name
  location                    = var.location
  storage_class               = "STANDARD"
  uniform_bucket_level_access = true
  public_access_prevention    = "enforced"
  force_destroy               = var.force_destroy
  labels                      = var.labels

  versioning {
    enabled = var.versioning
  }

  soft_delete_policy {
    retention_duration_seconds = var.soft_delete_seconds
  }

  dynamic "retention_policy" {
    for_each = var.retention_seconds == null ? [] : [var.retention_seconds]
    content {
      retention_period = tostring(retention_policy.value)
      is_locked        = false
    }
  }

  dynamic "lifecycle_rule" {
    for_each = var.noncurrent_days == null ? [] : [var.noncurrent_days]
    content {
      condition {
        days_since_noncurrent_time = lifecycle_rule.value
        num_newer_versions         = var.noncurrent_min_newer
        with_state                 = "ARCHIVED"
      }
      action {
        type = "Delete"
      }
    }
  }
}

output "name" {
  value = google_storage_bucket.this.name
}

output "url" {
  value = google_storage_bucket.this.url
}

output "posture" {
  value = {
    public_access_prevention = google_storage_bucket.this.public_access_prevention
    uniform_access           = google_storage_bucket.this.uniform_bucket_level_access
    location                 = google_storage_bucket.this.location
    force_destroy            = google_storage_bucket.this.force_destroy
    versioning               = google_storage_bucket.this.versioning[0].enabled
    soft_delete_seconds      = google_storage_bucket.this.soft_delete_policy[0].retention_duration_seconds
    retention_locked         = anytrue([for r in google_storage_bucket.this.retention_policy : r.is_locked])
    retention_seconds        = try(google_storage_bucket.this.retention_policy[0].retention_period, null)
    labels                   = google_storage_bucket.this.labels
    noncurrent_min_newer     = try([for r in google_storage_bucket.this.lifecycle_rule : one(r.condition).num_newer_versions if one(r.condition).num_newer_versions != null][0], null)
  }
}
