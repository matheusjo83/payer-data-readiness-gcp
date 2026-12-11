# ADR 0008 — Lifecycle, independent cleanup and GCP-side watchdog

Status: **accepted** (mandated by brief §5) · 2026-12-11

Preflight → authorization → estimate → lease → registry → plan → deploy → tests → export →
destroy → audit → reconcile → release → report. Cleanup is independent of the main pipeline, in
three stages: **plan** (read-only identity), **execute**, **verify**; idempotent, auditable, able
to handle partial provisioning and interrupted campaigns, restricted to authorized resources,
protected against wrong deletions. The watchdog is Cloud Scheduler + a Cloud Run Job in the
control project, **dry-run until separately approved** (G-11); it requires registry, labels,
expiry, lease state and inactivity to agree, and applies a hard age cap in the campaign project.
Budgets alert only. Offline implementation and tests from v0.2.0
(`lifecycle/pdr_lifecycle/`); a minimal real cleanup test is required before experimental load
(brief §5). See docs 10 and 11.
