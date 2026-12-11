# Campaign VPC: one subnet for Direct VPC egress (at least /26 [D]), Private Services Access for
# Cloud SQL private IP, no Cloud NAT, no external addresses (ADR 0006).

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

variable "subnet_cidr" {
  type    = string
  default = "10.10.0.0/24"
  validation {
    condition     = tonumber(split("/", var.subnet_cidr)[1]) <= 26
    error_message = "Direct VPC egress needs a subnet of at least /26."
  }
}

variable "psa_prefix_length" {
  type    = number
  default = 20
}

resource "google_compute_network" "this" {
  project                 = var.project_id
  name                    = var.name
  auto_create_subnetworks = false
  routing_mode            = "REGIONAL"
}

resource "google_compute_subnetwork" "this" {
  # checkov:skip=CKV_GCP_26:Flow logs are billed log ingestion; enabled per security campaign by decision, not by default (doc 09 §4)
  project                  = var.project_id
  name                     = "${var.name}-${var.region}"
  region                   = var.region
  network                  = google_compute_network.this.id
  ip_cidr_range            = var.subnet_cidr
  private_ip_google_access = true
}

resource "google_compute_global_address" "psa" {
  project       = var.project_id
  name          = "${var.name}-psa"
  purpose       = "VPC_PEERING"
  address_type  = "INTERNAL"
  prefix_length = var.psa_prefix_length
  network       = google_compute_network.this.id
}

resource "google_service_networking_connection" "psa" {
  network                 = google_compute_network.this.id
  service                 = "servicenetworking.googleapis.com"
  reserved_peering_ranges = [google_compute_global_address.psa.name]
}

# Explicit rules for visibility in the audit; the implied rules already deny ingress.
resource "google_compute_firewall" "deny_ingress" {
  project   = var.project_id
  name      = "${var.name}-deny-all-ingress"
  network   = google_compute_network.this.id
  direction = "INGRESS"
  priority  = 65000
  deny {
    protocol = "all"
  }
  source_ranges = ["0.0.0.0/0"]
}

resource "google_compute_firewall" "allow_internal" {
  project   = var.project_id
  name      = "${var.name}-allow-internal"
  network   = google_compute_network.this.id
  direction = "INGRESS"
  priority  = 1000
  allow {
    protocol = "tcp"
  }
  source_ranges = [var.subnet_cidr]
}

output "network_id" {
  value = google_compute_network.this.id
}

output "network_name" {
  value = google_compute_network.this.name
}

output "subnet_id" {
  value = google_compute_subnetwork.this.id
}

output "subnet_name" {
  value = google_compute_subnetwork.this.name
}

output "psa_connection" {
  value = google_service_networking_connection.psa.id
}
