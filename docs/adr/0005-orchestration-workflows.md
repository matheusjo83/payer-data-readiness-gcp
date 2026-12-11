# ADR 0005 — Workflows and Cloud Run Jobs; GCS lease for exclusion

Status: **accepted, conditional** · 2026-12-11 (Q-04; lease mechanism required by brief §5)

Workflows runs the ordered steps with retries and timeouts; Cloud Scheduler only for the watchdog
(and schedules in a sustained-operation scenario). Mutual exclusion (dbt build; campaign, cleanup,
watchdog) uses a lease object written with GCS generation preconditions (`ifGenerationMatch`,
doc 10 §3). Airflow is not deployed; outputs, not schedulers, are compared for equivalence. The
lease library (`lifecycle/pdr_lifecycle/lease.py`) is tested offline from v0.2.0; a real
conditional-write test is level A (G-08).
