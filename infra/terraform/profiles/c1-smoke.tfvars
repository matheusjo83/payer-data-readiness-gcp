# C1 smoke profile (doc 14). Sizes mirror cost/cost-model.json scenario c1_smoke
# (tests/test_profiles.py keeps them in step). Project IDs, images and runtime SAs are supplied at
# run time, never committed.
campaign   = "c1"
legacy_db  = { vcpu = 1, memory_mib = 3840, disk_gib = 10 }
catalog_db = { vcpu = 1, memory_mib = 3840, disk_gib = 10 }
pipeline = {
  cpu       = "4"
  memory    = "16Gi"
  timeout_s = 3600
  steps     = ["seed", "pbm", "synthea", "ingest", "dbt", "fhir-publish", "api-check"]
}
api = {
  gateway       = { cpu = "0.5", memory = "1Gi" }
  hapi-patient  = { cpu = "1.5", memory = "3Gi" }
  hapi-provider = { cpu = "1.5", memory = "3Gi" }
  fhir-auth     = { cpu = "0.5", memory = "1Gi" }
}
control_vm = { enabled = false, machine_type = "e2-standard-4", external_ip = false, max_run_hours = 4 }
