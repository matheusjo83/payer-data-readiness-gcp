# ADR 0004 — DuckLake catalog on Cloud SQL; data path decided by a spike

Status: **proposed** (architecture approved conditionally under Q-04; the data path itself waits
for spike S-01, doc 19) · 2026-12-11

Catalog on its own Cloud SQL instance (keeps catalog WAL out of the legacy slot measurements, as
AWS ADR 0005 reasoned). Data path on GCS: prefer DuckDB with a short-lived token from the service
account (if DuckDB 1.5.6 supports it), else a Cloud Run Cloud Storage volume mount (gcsfuse).
**No permanent credential**: an HMAC key is not authorized (brief §3, §4.1) and would need an
explicit risk acceptance (Q-06). Local-disk data path rejected: Cloud Run's filesystem is memory
and does not persist between executions. If neither option is viable, alternatives are compared on
security, cost, complexity and equivalence before any decision.
