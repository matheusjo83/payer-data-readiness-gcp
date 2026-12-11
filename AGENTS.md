# Agent instructions

Shared rules for every agent (Claude Code, OpenAI Codex, others). [CLAUDE.md](CLAUDE.md) repeats
the project rules; the two files must stay consistent. Read [docs/status.md](docs/status.md) for
the current state, the [handoff](docs/collaboration/HANDOFF.md) for the last verified state, and
[docs/05-approvals.md](docs/05-approvals.md) for what is and is not authorized.

## Before any change (no agent has exclusive use of this directory)

1. Check the current directory (`/home/matheusjo/repositories/payer-data-readiness-gcp`).
2. Run `git status`.
3. Check branches, worktrees, stashes and recent commits.
4. Identify versioned and unversioned changes and who made them.
5. Read the [handoff](docs/collaboration/HANDOFF.md).
6. Read the [work log](docs/collaboration/WORK_LOG.md).
7. Read this file.
8. Read [CLAUDE.md](CLAUDE.md).
9. Read the [ADRs](docs/adr/README.md) and the [backlog](docs/04-release-plan.md).
10. Read the repository's local agent memory when available.
11. Identify work in progress or decisions recorded by other agents.
12. Assess possible conflicts before editing files.

## Never, without the owner's explicit authorization

`git reset --hard`; `git clean`; a `git checkout` or `git restore` that overwrites someone else's
changes; `git push --force`; deleting branches with unintegrated work; deleting files produced by
another agent; rewriting shared history; `git stash` over someone else's changes.

When work is concurrent, prefer separate branches and worktrees. If ownership of a change is in
doubt, stop only the conflicting activity, record the situation in the handoff, and ask; keep
independent safe work moving.

## Other repositories

Never modify the upstream, AWS or Azure repositories, nor the owner's local checkouts of the
original and AWS projects (the AWS checkout may be on a work branch with uncommitted changes from
another agent). Read them only in independent clones outside this directory.

## Authorizations

GCP operations, remote creation, pushes, workflow runs, image publication and secrets need the
gate named in docs/05-approvals.md. The current authorizations are A-02 (G-00, local) and A-03
(v0.2.0, offline).

## After substantive work

Update the handoff; append to the [work log](docs/collaboration/WORK_LOG.md): date, agent,
session start and end time, work done and in progress, files changed, commits, commands, tests and
results, decisions, blockers, risks, next steps, pending authorizations. Keep code, docs and
commits in English; communication with the owner may be in Portuguese.
