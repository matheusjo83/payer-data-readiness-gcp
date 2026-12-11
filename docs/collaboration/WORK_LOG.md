# Work log

Append-only. Each entry: date, agent, session start/end, files, commands, tests, evidence, pending.

## 2026-12-11 — Claude Code (Opus 5.5) — discovery and planning (v0.1.0)

- Session: start about 2026-12-11T11:54-03:00 (first clone), end 2026-12-11T12:09:30-03:00. Active AI-assisted time
  is this interval; human active time not recorded.
- Read-only: cloned upstream (`659ffa0`, v3.10.0) and AWS (`main` `1b8d7c1`) into a scratch
  directory; inspected the owner's local AWS checkout with read-only git commands only.
- Official documentation and public price pages read without authentication; price pages saved as
  text snapshots with SHA-256 (docs/evidence/v0.1.0/price-snapshots).
- Finding: a page-reading agent returned empty bodies for client-rendered price pages; one
  documentation fetch was refused by the permission mode; values were taken from `curl` HTML only.
- Finding: IAM Deny management requires `roles/iam.denyAdmin` on the organization (docs); the
  account's organization status is unknown (Q-03).
- Finding: upstream has no X12 component (only X12 review action codes inside FHIR resources).
- Created: README, AGENTS, CLAUDE, .gitignore, upstream.lock (proposed), docs 00–17, status,
  ADRs 0001–0009 (proposed), cost/prices.us-central1.json, cost/cost-model.json, cost/estimate.json,
  tools/cost/estimate.py, tests/test_estimate.py, collaboration files, evidence README and sources.
- Adjusted: C1 parameters reduced (window 4 → 3.5 h, API 1.5 → 1 h, logs 0.5 → 0.3 GiB) after the
  first estimate left a USD 0.13 margin; the cost test now requires a margin of at least 0.25.
- Tests: 9/9 unit tests pass; estimator exit 0.
- Local `git init` (no commit). No commit, push, GCP call or workflow run.
- Pending: owner decisions Q-01 … Q-12; backlog 0.1-09; G-00.

## 2026-12-11 — Claude Code (Opus 5.5) — G-00 (owner decisions, checks, first local commit)

- Session: start 2026-12-11T12:14-03:00; this entry written at 12:27-03:00 (session continues
  with v0.2.0, next entry).
- Pre-change checks: directory, `git status` (no commits, all untracked), branches, worktrees,
  stashes, HANDOFF, WORK_LOG, AGENTS, CLAUDE, ADRs, backlog; no other agent's work in progress
  here; memory directory empty.
- Read-only: AWS repository cloned again into a scratch directory (`main` now `11c345a`, PR #11
  merged); the owner's local AWS checkout was not touched.
- Incorporated the owner's approval brief: Q-01 (v3.10.0), Q-02 (us-central1), Q-03 (no
  organization), Q-04 (conditional architecture), Q-05 (reuse with provenance), Q-07/Q-08 (budget
  lines, C1 target + emergency margin), Q-10 (two projects). New open questions Q-13…Q-16.
- Files: docs 01–17 updated, docs 18 (threat model) and 19 (spikes) new, ADRs 0001–0009 updated,
  0010–0012 new, `upstream.lock` approved, `cost/cost-model.json` budget block, AGENTS/CLAUDE
  aligned (brief §9), `.gitignore` hardened (tfvars, backend files, plan JSON, results).
- Code: `tools/security/patterns.py` and `tools/checks/check_repo.py` adapted from AWS `11c345a`
  (MIT, ledger doc 17); `tools/checks/check_provenance.py` and `tests/test_check_repo.py` new.
- finding: six numbered documents had no status line (caught by the new rule, fixed).
- finding: the licence check first missed the copyright notice split across two lines (fixed by
  whitespace normalization).
- Ignored files reviewed: only `__pycache__/` present; no secrets.
- Tests: 19/19 unit tests; repository check 0 findings; provenance check 0 findings;
  price-snapshot SHA-256 verified.
- No GCP call, no remote, no push.
