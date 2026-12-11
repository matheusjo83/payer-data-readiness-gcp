# 25. SD-02: Checkov 3.4.14 and asteval advisories — offline investigation

Status: investigated 2026-12-11 (third brief §4). **Open security debt**; not hidden, not overridden.
Levels: [D] advisory text and package metadata; [I] inspection of the installed Checkov code;
[L] local probe (`tools/security/sd02_probe.py`, output in `docs/evidence/v0.3.0/supply-chain/`).

| # | Question | Answer |
|---|---|---|
| 1 | Identifiers | GHSA-9w56-46f6-3qhx (sandbox escape: memory read/write through numpy `ctypes`, CVSS 5.5, published 2026-08-20) and PYSEC-2026-3807 = CVE-2026-55244 = GHSA-89v8-rhwq-hf77 (expressions can raise `SystemExit`/`BaseException`) [D] |
| 2 | Affected asteval | < 1.0.9 [D] |
| 3 | Fixed asteval | 1.0.9; latest 1.0.10 [D: PyPI] |
| 4 | Checkov used | 3.4.14 (also the latest on PyPI on 2026-12-11; released 2026-12-01) [D] |
| 5 | Declared constraint | `asteval==1.0.6` (exact pin in Checkov's `requires_dist`) [D] |
| 6 | Official fixed Checkov | none yet (latest release still pins 1.0.6) [D] |
| 7 | Upstream fix | asteval fixed upstream (1.0.9); Checkov has not adopted it [D] |
| 8 | Applicability | Checkov evaluates Terraform expressions with `Interpreter(symtable=SAFE_EVAL_DICT, use_numpy=False, minimal=True)` [I]. The ctypes escape needs numpy symbols, which are absent [I]; the probe payloads (ctypes primitive, `raise SystemExit`, generator `throw`, dunder access) all end in `ValueError` with the process alive [L]. Not proof of absence: other expressions were not explored |
| 9 | Attack surface | Terraform files scanned by CI. On `push`, files merged through protected PRs; on `pull_request` from a fork, **untrusted** files [I] |
| 10 | Exploitation by untrusted Terraform | possible in principle for a fork PR; but a fork PR already runs code of its choosing in this workflow (the PR's own scripts), on a GitHub-hosted ephemeral runner with read-only contents, no secrets, no id-token. Exploiting asteval gives **no privilege beyond what such a PR already has** [H]. Public repositories also require approval before first-time contributors' workflows run (GitHub default; to verify in the repository settings) |
| 11 | Alternative scanners | tfsec (merged into Trivy), Trivy misconfiguration scanning, KICS, Terrascan, TFLint (already used, rules differ). Replacing Checkov needs a coverage comparison and an ADR (not done) |
| 12 | Coverage impact of removing Checkov | loses 95 passing checks and the triaged 23 skips (doc 09 §4); TFLint + `terraform test` assertions + mutations cover the project's own guardrails but not Checkov's generic catalogue |

## Mitigations in place (v0.3.0)

- Checkov runs **only** in its own CI job (`checkov`): workflow permissions `contents: read`; no
  token in the step environment (`env -i`), no secrets, no `id-token`, `persist-credentials: false`;
  ephemeral GitHub-hosted runner; hash-locked install (`--require-hashes --no-deps`).
- The scan runs in a **new network namespace**; isolation is verified by a failing connection
  attempt before the scan, otherwise a visible warning (`tools/terraform/checkov-isolated.sh`).
- The Terraform job no longer installs or runs Checkov.
- No authenticated job exists; Q-18 rule: before any authenticated workflow, SD-02 must be resolved
  or a demonstrated mitigation approved by the owner. Authenticated jobs, when they exist, must not
  share a job or runner with Checkov.

## Decision state

Kept as temporary debt (doc 15 SD-02). Review: every Checkov release and before G-07. Closing
condition: a Checkov release that allows asteval ≥ 1.0.9, hash-locked and re-audited. Forced
override: not done (needs a specific authorization and compatibility tests). Replacement: only
after a coverage comparison and an ADR.

## Fourth brief review (§5): what the isolation does and does not cover

Status: **exposure reduction, not a fix.** `use_numpy=False` and `minimal=True` in Checkov's
calls are not proof that the asteval advisories are unreachable; the job is treated as if Checkov
could run arbitrary code as the runner user.

| Concern | Finding (2026-12-11) | Level |
|---|---|---|
| `GITHUB_TOKEN` effective permissions | workflow `contents: read`; the Checkov job now `permissions: {}` (no scope); repository default workflow permissions `read`; Actions cannot approve PRs | inspection (`ci.yml`, `GET …/actions/permissions/workflow`) |
| Token in the step environment | none: no `env:` passes it; `checkov-isolated.sh` runs Checkov under `env -i` with only `PATH` and `HOME` | inspection |
| Checkout credential persistence | `persist-credentials: false` in every job: no token in `.git/config` | inspection |
| Runner files and variables | Checkov runs as the runner user and can read the workspace and runner temp files (the repository is public; no secrets exist: 0 repository secrets, 0 variables). The runner's job token lives in the worker process, not in files; reading it would need ptrace of an ancestor, refused under Ubuntu's default Yama scope [H] | inspection + hypothesis |
| Network | none inside the scan (network namespace, verified in CI logs): nothing read could be sent out | CI evidence (run 48831208952) |
| Artifacts shared between jobs | none (no upload/download steps) | inspection |
| Caches | none configured (`setup-python` without `cache:`); repository cache count 0 | inspection (`GET …/actions/caches`) |
| Fork code execution | `pull_request` (not `pull_request_target`): fork runs get a read-only token and no secrets; first-time contributors need approval | inspection (`…/fork-pr-contributor-approval`) |
| Lateral movement to privileged jobs | each job runs on a fresh hosted VM; no job in this repository holds cloud identity (`id-token` absent, enforced by `check_workflows.py`); no artifact or cache channel to poison | inspection |
| Required checks | `checkov` remains a required check of `protect-main`; not removed | ruleset (id 29295674) |

Recommendations for the owner (GitHub settings, not changed by this session): set Actions to
require SHA pinning (`sha_pinning_required`, every action is already pinned) and require approval
for all outside collaborators' fork runs.

Tracking: re-check Checkov and asteval releases for a fixed pin before any authenticated workflow
exists (G-10); this review is repeated then. Until a fixed release is pinned, SD-02 stays a
temporarily accepted exception (A-07 §5).

Check of 2026-12-11 (PyPI JSON API): the latest Checkov, 3.4.14 (the pinned version), still
requires `asteval==1.0.6`; asteval 1.0.10 exists. No official Checkov fix yet; overriding the pin
would run Checkov with a dependency it does not declare, so it is not done.
