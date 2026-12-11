# Discovery sources (2026-12-11)

## Repositories (read-only, independent clones outside this repository)

| Repository | Ref read | Commit | How |
|---|---|---|---|
| matheusjo83/payer-data-readiness | tag v3.10.0 = `main` | `659ffa0de138ac3d9293a1387317a6646c96acaa` | `git clone` (HTTPS, public); `gh release list` |
| matheusjo83/payer-data-readiness-aws | `main` | `1b8d7c1` | `git clone`; `gh pr list` (open PR #11); `git diff --stat main origin/cleanup-workflow-lease` |
| Owner's local AWS checkout | branch `cleanup-workflow-lease` at `173f6dc`, uncommitted changes in `lifecycle/pdr_lifecycle/{cleanup,lease}.py`, `tests/test_lease.py` | — | `git status`, `git log`, `git branch -a`, `git worktree list`, `git stash list` only; nothing modified |
| matheusjo83/payer-data-readiness-gcp | does not exist on GitHub (`gh repo view` failed) | — | — |

Files read upstream: README, AGENTS, CLAUDE, LICENSE, CHANGELOG (partial), docker-compose files,
requirements.txt, workflows list, Makefile (k6, targets), Dockerfiles, docs/collaboration/HANDOFF.md,
docs/backlog.md (headings), docs/traceability/requirements.csv (header), grep for X12.

Files read in AWS: AGENTS, CLAUDE, README, upstream.lock, docs/status.md, docs/02, 03, 06, 09, 18
(part), 19 (part), 20, compatibility-matrix, ADR 0001, 0004, 0005, 0008, 0010, evidence record of
tag-run 48678520244.

## Official Google Cloud documentation (unauthenticated HTTPS, read 2026-12-11)

`cloud.google.com/...` documentation URLs redirect (301) to `docs.cloud.google.com/...`.

- sql/docs/postgres/replication/configure-logical-replication — wal2json, pgoutput, test_decoding supported; `cloudsql.logical_decoding` needs a restart; REPLICATION user in `cloudsqlsuperuser`.
- sql/docs/postgres/users — `postgres` has no SUPERUSER or REPLICATION.
- sql/docs/postgres/flags — `max_slot_wal_keep_size` (read through a summary: pending).
- run/docs/configuring/task-timeout — up to 168 h; jobs/memory-limits — max 32 GiB; services/cpu — max 8 vCPU.
- run/docs/reference/container-contract — in-memory writable filesystem; no privileged containers.
- run/docs/configuring/jobs/in-memory-volume-mounts; run/docs/configuring/vpc-direct-vpc; run/docs/configuring/networking-best-practices; sql/docs/postgres/connect-run.
- storage/docs/request-preconditions, consistency, soft-delete, object-versioning, bucket-lock.
- iam/docs/workload-identity-federation-with-deployment-pipelines (GitHub section).
- iam/docs/deny-overview, deny-access (Deny Admin "on the organization"), deny-permissions-support.
- resource-manager/docs/tags/tags-overview (tags vs labels table); iam/docs/tags-access-control; iam/docs/conditions-overview.
- billing/docs/how-to/budgets; billing/docs/how-to/disable-billing-with-notifications.
- healthcare-api/docs/concepts/fhir, how-tos/fhir-profiles.
- developer.hashicorp.com/terraform/language/backend/gcs.

## Public price pages (snapshots in `price-snapshots/`, with `SHA256SUMS`)

sql/pricing, run/pricing, storage/pricing, artifact-registry/pricing, stackdriver/pricing,
secret-manager/pricing, scheduler/pricing, workflows/pricing, vpc/network-pricing, nat/pricing.
The static HTML carries the us-central1 tables; other regions were not extracted.

Some pages were first fetched through a page-reading agent that returned empty bodies; the values
used come only from the HTML retrieved with `curl` and converted to text.
