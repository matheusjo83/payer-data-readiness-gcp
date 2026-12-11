# Handoff

Last verified state: 2026-12-11T12:27-03:00 (Claude Code, Opus 5.5) — G-00 local commit.

## Where things are

- Directory: `/home/matheusjo/repositories/payer-data-readiness-gcp`, branch `main`, first local
  commit (G-00, authorization A-02). **No remote, no push.**
- Owner decisions Q-01…Q-08, Q-10 incorporated (docs/05-approvals.md §3); ADRs 0001–0012 updated;
  threat model (doc 18) and spikes (doc 19) added; repository, provenance and licence checks added.
- Next activity: v0.2.0 offline (authorization A-03) on branch `v0.2.0-offline`.

## Authorizations

- Granted: A-01 (planning), A-02 (G-00 partial, local commit), A-03 (v0.2.0 offline).
- Not granted: remote, push, any GCP action or login, real WIF, APIs, billing, apply, plan with
  cloud authentication, campaigns, spend; changes to original, AWS or Azure repositories; any use
  of the project "My First Project".

## Tests run

- `python3 -m unittest discover -s tests` → 19 tests OK.
- `python3 tools/checks/check_repo.py` → 0 findings; `python3 tools/checks/check_provenance.py` → 0 findings.

## Do not touch

The owner's local AWS checkout `/home/matheusjo/repositories/payer-data-readiness-aws` (branch
`cleanup-workflow-lease`, uncommitted changes from another agent) and the original project's checkout.
