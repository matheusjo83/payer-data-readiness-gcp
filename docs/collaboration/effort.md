# Effort records (Q-12)

Status: structured record, started 2026-12-11 (method: doc 13 §3c). Every value is **measured**
(from timestamps written during the session or from a runner's own timing) or **estimate**, and
says which. Nothing is reconstructed: a value not recorded at the time stays "not recorded".
Times are local (UTC-03:00).

## Sessions

| Date | Agent | Activity | Agent session (measured from the work log) | Human active time | Rework | Blockers / incidents |
|---|---|---|---|---|---|---|
| 2026-12-11 | Claude Code (Opus 5.5) | v0.1.0 discovery and planning | about 11:54–12:09:30 (start approximate: first clone) | not recorded | C1 parameters reduced after the first estimate | client-rendered price pages unreadable by the page agent |
| 2026-12-11 | Claude Code (Opus 5.5) | G-00 local: decisions, checks, first commit | 12:14–12:27 | not recorded | six documents without status lines; licence check whitespace | — |
| 2026-12-11 | Claude Code (Opus 5.5) | v0.2.0 offline | about 12:28–13:05 (one context compaction in between) | not recorded | Terraform test type and reference errors; e-mail and placeholder rules | — |
| 2026-12-11 | Claude Code (Opus 5.5) | v0.2.0 review, G-00 completion, v0.3.0 offline | from 13:08 (end in the work log) | not recorded | lease and cleanup defects found by new scenario tests (doc 23 §2, doc 11 §1) | — |

## Execution times (measured by the tools)

| Date | What | Duration | Source |
|---|---|---|---|
| 2026-12-11 | `python3 -m unittest discover -s tests` (154 tests) | 0.37 s | unittest summary |
| 2026-12-11 | `tools/terraform/check.sh --mutations` (local, toolchain cached) | 190 s | `date` before and after |
| — | CI runs | none yet (no remote before G-00) | — |
| — | Provisioning | none (no GCP activity) | — |

## Components: reused versus GCP-specific

Reused with provenance (doc 17 §1): `tools/security/patterns.py`, `tools/checks/check_repo.py`,
`tools/terraform/install.sh`, `lifecycle/pdr_lifecycle/lease.py` and its tests,
`tools/security/sanitize.py`. Written for GCP: Terraform roots and modules, IAM policy model and
checker, WIF generator, cleanup, watchdog, inventory, Terraform and workflow checks, cost model
revisions. Adaptation time per reused component: not recorded separately (records start now).
