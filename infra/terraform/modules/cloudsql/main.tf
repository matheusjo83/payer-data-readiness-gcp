# Cloud SQL for PostgreSQL 16, Enterprise, zonal, private IP only (ADR 0001, 0006, 0010).
# Campaign instances: no backups, no deletion protection, no disk autoresize (cost bound).
# Passwords are generated here and therefore stored in Terraform state [H] (RG-25).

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

variable "vcpu" {
  type = number
}

variable "memory_mib" {
  type = number
}

variable "disk_gib" {
  type    = number
  default = 10
}

variable "private_network" {
  description = "VPC self link or id with Private Services Access."
  type        = string
}

variable "flags" {
  description = "Extra database flags (added to the logging baseline; must not repeat its names)."
  type        = map(string)
  default     = {}
}


variable "databases" {
  type    = list(string)
  default = []
}

variable "users" {
  type    = list(string)
  default = []
}

variable "labels" {
  type = map(string)
}

variable "deletion_protection" {
  type    = bool
  default = false
}

resource "google_sql_database_instance" "this" {
  # checkov:skip=CKV_GCP_14:Campaign instances are ephemeral; backups add cost and retained-backup residue (RG-21, doc 09 §4)
  # checkov:skip=CKV_GCP_79:PostgreSQL 16 is the upstream baseline version; equivalence requires it (Q-01)
  # checkov:skip=CKV_GCP_6:ENCRYPTED_ONLY enforces TLS; client certificates would change upstream connections (Auth Proxy evaluated in S-02)
  # checkov:skip=CKV2_GCP_13:log_duration logs every statement: log volume and cost (USD 0.50/GiB) without a requirement
  # checkov:skip=CKV_GCP_110:pgAudit needs an extension upstream does not use; log volume; synthetic data only
  # checkov:skip=CKV_GCP_111:Statement logging of all statements is too voluminous; log_statement=ddl is set
  project             = var.project_id
  name                = var.name
  region              = var.region
  database_version    = "POSTGRES_16"
  deletion_protection = var.deletion_protection

  settings {
    edition                     = "ENTERPRISE"
    tier                        = "db-custom-${var.vcpu}-${var.memory_mib}"
    availability_type           = "ZONAL"
    disk_type                   = "PD_SSD"
    disk_size                   = var.disk_gib
    disk_autoresize             = false
    deletion_protection_enabled = var.deletion_protection
    user_labels                 = var.labels

    ip_configuration {
      ipv4_enabled    = false
      private_network = var.private_network
      ssl_mode        = "ENCRYPTED_ONLY"
    }

    backup_configuration {
      enabled                        = false
      point_in_time_recovery_enabled = false
    }

    # Low-volume security logging baseline (Checkov triage, doc 09 §4). Logging does not change
    # query results or WAL: an operational difference, not a functional one (doc 08 §2).
    database_flags {
      name  = "log_checkpoints"
      value = "on"
    }
    database_flags {
      name  = "log_connections"
      value = "on"
    }
    database_flags {
      name  = "log_disconnections"
      value = "on"
    }
    database_flags {
      name  = "log_lock_waits"
      value = "on"
    }
    database_flags {
      name  = "log_hostname"
      value = "on"
    }
    database_flags {
      name  = "log_min_messages"
      value = "error"
    }
    database_flags {
      name  = "log_error_verbosity"
      value = "default"
    }
    database_flags {
      name  = "log_min_error_statement"
      value = "error"
    }
    database_flags {
      name  = "log_statement"
      value = "ddl"
    }

    dynamic "database_flags" {
      for_each = var.flags
      content {
        name  = database_flags.key
        value = database_flags.value
      }
    }
  }
}

resource "google_sql_database" "this" {
  for_each = toset(var.databases)
  project  = var.project_id
  instance = google_sql_database_instance.this.name
  name     = each.value
}

resource "random_password" "user" {
  for_each = toset(var.users)
  length   = 32
  special  = false
}

resource "google_sql_user" "this" {
  for_each = toset(var.users)
  project  = var.project_id
  instance = google_sql_database_instance.this.name
  name     = each.value
  password = random_password.user[each.value].result
}

output "name" {
  value = google_sql_database_instance.this.name
}

output "connection_name" {
  value = google_sql_database_instance.this.connection_name
}

output "private_ip" {
  value = google_sql_database_instance.this.private_ip_address
}

output "passwords" {
  value     = { for u in var.users : u => random_password.user[u].result }
  sensitive = true
}

# Security- and cost-relevant settings, read from the resource, for tests and the audit.
output "posture" {
  value = {
    database_version    = google_sql_database_instance.this.database_version
    edition             = google_sql_database_instance.this.settings[0].edition
    availability_type   = google_sql_database_instance.this.settings[0].availability_type
    ipv4_enabled        = google_sql_database_instance.this.settings[0].ip_configuration[0].ipv4_enabled
    ssl_mode            = google_sql_database_instance.this.settings[0].ip_configuration[0].ssl_mode
    backups_enabled     = google_sql_database_instance.this.settings[0].backup_configuration[0].enabled
    deletion_protection = google_sql_database_instance.this.deletion_protection
    disk_autoresize     = google_sql_database_instance.this.settings[0].disk_autoresize
    region              = google_sql_database_instance.this.region
    flags               = { for f in google_sql_database_instance.this.settings[0].database_flags : f.name => f.value }
    labels              = google_sql_database_instance.this.settings[0].user_labels
  }
}
