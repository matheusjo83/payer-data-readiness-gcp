# 20. Publication review for G-00 (Q-11)

Status: completed 2026-12-11 before the first push (authorization A-05). Re-run before every later
publication that adds history.

| Check (Q-11) | Method | Result |
|---|---|---|
| Repository name available | `gh repo view <owner>/payer-data-readiness-gcp` | not found: available; the owner's account holds the upstream and AWS repositories |
| Authenticated GitHub account | `gh auth status`, `gh api user` | the owner's account (same owner as the other projects) |
| Licences and attributions | `LICENSE` (MIT, same holder as upstream and AWS); `check_provenance.py` (ledger rows, per-file notices, provider licences); doc 17 §3 | 0 findings |
| Secrets in the working tree | `check_repo.py` (GCP identifiers, keys, tokens, e-mails, local paths) | 0 findings, 143 files |
| Secrets in the whole history | every blob of every commit (`git rev-list --all`, 4 commits, 152 distinct blobs) scanned with the same patterns; price snapshots and the pattern/test files exempt as in the check | 0 findings |
| Ignored files | `git status --ignored` | only `.tools/` (toolchain), `.terraform/` provider caches and `__pycache__/`; nothing published |
| Personal information | history search for personal e-mail domains, phone, identity documents, immigration terms | none in content; commit author metadata uses the e-mail already public in the owner's AWS repository commits |
| Local user paths | history search for `/home/…` | present in older commits of `AGENTS.md` and `HANDOFF.md` (the local checkout path, revealing only the local user name, which matches the public handle); removed from the current files; a new `local user path` rule now refuses them; history not rewritten (forbidden by AGENTS.md) |
| Account and project identifiers | patterns for project numbers, SA e-mails, billing IDs, Cloud SQL connection names, Cloud Run URLs | none (no GCP resource exists); test fixtures use placeholders (`1000001`, `2000002`, `example-owner`, `*.invalid`) |
| Credentials and tokens | patterns for OAuth tokens, API keys, HMAC IDs, SA key fields, GitHub tokens, PEM keys | none |
| Evidence content | `docs/evidence/v0.1.0` (public price pages, source list), `v0.2.0` (offline results) | public or synthetic only |
| Local agent memory | repository tree and the agents' memory directory | no memory file in the repository; the agent memory directory is outside it and empty |
| Data from other repositories | doc 17 §1 rows (MIT, same holder, merged `main` commits only); no upstream code; no open branch or PR content | compliant |
| Immigration-process documents | search above | none |

Residual: commit metadata (author name and e-mail) and the older local path strings are public
once pushed; both were judged acceptable above and cannot be removed without rewriting history.
