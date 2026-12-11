# G-A experimental control at 1x (ADR 0001): the serverless stack stays minimal and the VM runs
# upstream Compose. external_ip stays false until decision Q-14.
campaign   = "control"
legacy_db  = { vcpu = 1, memory_mib = 3840, disk_gib = 10 }
catalog_db = { vcpu = 1, memory_mib = 3840, disk_gib = 10 }
pipeline = {
  cpu       = "4"
  memory    = "16Gi"
  timeout_s = 3600
  steps     = ["seed"]
}
api = {
  gateway       = { cpu = "0.5", memory = "1Gi" }
  hapi-patient  = { cpu = "1.5", memory = "3Gi" }
  hapi-provider = { cpu = "1.5", memory = "3Gi" }
  fhir-auth     = { cpu = "0.5", memory = "1Gi" }
}
control_vm = { enabled = true, machine_type = "e2-standard-4", external_ip = false, max_run_hours = 4 }
