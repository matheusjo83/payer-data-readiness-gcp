# ADR 0011 — Reuse of cloud-neutral AWS components, with provenance

Status: **accepted** · 2026-12-11 (Q-05)

Cloud-neutral components of `payer-data-readiness-aws` may be copied and adapted. Priority list
(brief Q-05): test frameworks, equivalence validators, evidence generators, sanitization,
cost estimators and controls, benchmark method, cleanup strategies, lease mechanisms, document
structure, security guardrails, CI checks, failure and recovery tests.

Rules: every copy is recorded in doc 17 with source repository, commit, original path, licence
(MIT, copyright notice kept in the file header), changes, justification and GCP-specific
limitations; code from open branches or PRs is copied only with that state named; the source
repositories are never modified (read in an independent clone, never the owner's local checkout).
`tools/checks/check_provenance.py` verifies that every file listed in the ledger carries a
provenance header naming the same commit.
