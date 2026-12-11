# Offline tests of the bootstrap root with a mocked provider (level S).

mock_provider "google" {}

variables {
  control_project_id  = "pdr-control-test"
  campaign_project_id = "pdr-campaign-test"
  state_bucket        = "pdr-state-test"
  evidence_bucket     = "pdr-evidence-test"
  genesis_bucket      = "pdr-genesis-test"
}

run "control_buckets_keep_history_and_are_never_force_destroyed" {
  assert {
    condition = alltrue([for p in [module.state_bucket.posture, module.evidence_bucket.posture] :
    p.versioning && !p.force_destroy && p.soft_delete_seconds >= 604800 && p.public_access_prevention == "enforced" && p.uniform_access])
    error_message = "State and evidence: versioned, soft delete, never force-destroyed, private."
  }
  assert {
    condition     = module.evidence_bucket.posture.retention_seconds == "7776000" && !module.evidence_bucket.posture.retention_locked
    error_message = "Evidence retention exists and stays unlocked until a decision."
  }
  assert {
    condition     = module.state_bucket.posture.noncurrent_min_newer == 20
    error_message = "The state bucket never purges the last version of a deleted lease (doc 23)."
  }
}

run "default_compute_editor_is_removed_in_both_projects" {
  assert {
    condition     = length(google_project_iam_member_remove.default_compute_editor) == 2
    error_message = "ADR 0010: the automatic Editor grant is removed in both projects."
  }
  assert {
    condition     = alltrue([for r in google_project_iam_member_remove.default_compute_editor : r.role == "roles/editor"])
    error_message = "Only the Editor grant is removed."
  }
}

run "no_budget_without_a_billing_account" {
  assert {
    condition     = length(google_billing_budget.this) == 0
    error_message = "Budgets need a billing account supplied at run time."
  }
}

run "budgets_alert_at_the_approved_amounts" {
  variables {
    billing_account_id = format("%s-%s-%s", "AAAAAA", "AAAAAA", "AAAAAA")
  }
  assert {
    condition     = length(google_billing_budget.this) == 2
    error_message = "Cumulative and C1 budgets."
  }
  assert {
    condition     = google_billing_budget.this["c1"].amount[0].specified_amount[0].units == "5" && google_billing_budget.this["cumulative"].amount[0].specified_amount[0].units == "50"
    error_message = "C1 limit USD 5 and cumulative USD 50 (Q-07, Q-08)."
  }
  assert {
    condition     = alltrue([for b in google_billing_budget.this : b.budget_filter[0].credit_types_treatment == "EXCLUDE_ALL_CREDITS"])
    error_message = "Budgets track gross cost: credits are never assumed (ADR 0012)."
  }
}

run "apis_are_never_disabled_on_destroy" {
  assert {
    condition     = alltrue([for s in google_project_service.this : s.disable_on_destroy == false])
    error_message = "Destroying bootstrap must not disable APIs under running resources."
  }
}

run "rejects_another_region" {
  command = plan
  variables {
    region = "europe-west1"
  }
  expect_failures = [var.region]
}

run "lease_database_and_genesis_bucket" {
  assert {
    condition     = google_firestore_database.leases.name == "pdr-leases" && google_firestore_database.leases.location_id == "us-central1"
    error_message = "Named lease database in us-central1 (ADR 0013, A-09)."
  }
  assert {
    condition     = google_firestore_database.leases.delete_protection_state == "DELETE_PROTECTION_ENABLED"
    error_message = "The lease database keeps delete protection."
  }
  assert {
    condition     = module.genesis_bucket.posture.versioning && !module.genesis_bucket.posture.force_destroy && module.genesis_bucket.posture.retention_seconds == "7776000" && !module.genesis_bucket.posture.retention_locked
    error_message = "Genesis bucket: versioned, never force-destroyed, unlocked retention."
  }
}

run "lease_database_is_never_default" {
  command = plan
  variables {
    lease_database = "(default)"
  }
  expect_failures = [var.lease_database]
}

run "budgets_in_the_billing_account_currency" {
  variables {
    billing_account_id = format("%s-%s-%s", "AAAAAA", "AAAAAA", "AAAAAA")
    budget_currency    = "BRL"
    budget_rate        = 5.0
  }
  assert {
    condition     = google_billing_budget.this["c1"].amount[0].specified_amount[0].currency_code == "BRL" && google_billing_budget.this["c1"].amount[0].specified_amount[0].units == "25"
    error_message = "G-08: a BRL billing account needs BRL budgets, converted with a low rate."
  }
}
