# Workflows definition that orders the pipeline jobs (ADR 0005).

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
}

variable "source_file" {
  type = string
}

variable "env" {
  type    = map(string)
  default = {}
}

variable "labels" {
  type = map(string)
}

resource "google_workflows_workflow" "this" {
  project             = var.project_id
  name                = var.name
  region              = var.region
  service_account     = var.service_account
  source_contents     = file(var.source_file)
  user_env_vars       = var.env
  call_log_level      = "LOG_ERRORS_ONLY"
  labels              = var.labels
  deletion_protection = false
}

output "name" {
  value = google_workflows_workflow.this.name
}
