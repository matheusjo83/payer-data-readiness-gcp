# Performance profile (line "performance and scalability", priced after C1 measurements; not
# authorized). Larger databases and pipeline memory for 10x; values are hypotheses.
campaign   = "perf"
legacy_db  = { vcpu = 2, memory_mib = 7680, disk_gib = 20 }
catalog_db = { vcpu = 2, memory_mib = 7680, disk_gib = 20 }
pipeline = {
  cpu       = "8"
  memory    = "32Gi"
  timeout_s = 14400
  steps     = ["seed", "pbm", "synthea", "ingest", "dbt", "fhir-publish", "api-check", "cdc-check", "fhir-validate-all"]
}
api = {
  gateway       = { cpu = "1", memory = "2Gi" }
  hapi-patient  = { cpu = "2", memory = "6Gi" }
  hapi-provider = { cpu = "2", memory = "6Gi" }
  fhir-auth     = { cpu = "1", memory = "2Gi" }
}
control_vm = { enabled = false, machine_type = "e2-standard-4", external_ip = false, max_run_hours = 4 }
