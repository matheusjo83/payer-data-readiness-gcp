# ADR 0007 — Workload Identity Federation with impersonation

Status: **accepted** (mandated by brief §3) · 2026-12-11. The trust conditions are **not
considered sufficient until validated** by the isolated authentication test (G-07).

One pool and GitHub provider in the control project; attribute condition on numeric
`repository_owner_id` and `repository_id`, `ref == refs/heads/main`, and an environment present;
one service account per responsibility (deploy, run, cleanup, audit, publish; watchdog without
GitHub trust; bootstrap is the owner's own identity, never a key), each bound to one environment
and workflow file through a composite attribute. No service account keys, no HMAC keys, no
Owner/Editor. Offline: the condition and bindings are generated from `infra/iam/policy.json` and
tested statically (level S); real negative cases (branch, environment, workflow) at G-07. See doc 12.
