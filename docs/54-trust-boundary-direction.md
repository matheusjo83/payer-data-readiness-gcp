# 54. Trust boundary: direction after A24A-HIST (decision record)

Status: direction approved conceptually by the owner (2026-12-16). **Update 2026-12-16:** the agent
identity and the enforced human approval on GitHub are in place (A1 transition, §4); §1–§3 keep the
starting point. Workflows, host and gate are unchanged. Approvals stay disabled; the local gate is not
enabled; no candidate artifact has run. This record supersedes the boundary alternatives B and C of doc 48 §18 as candidates. The
facts of doc 48 §2.2 and §18 are kept.

## 1. Decision

- **No additional local infrastructure:** no dedicated VM, no new WSL distribution. Local resources are
  limited and shared by the local, AWS, GCP and future Azure implementations of the same product.
- **Execution boundary for candidate artifacts:** GitHub-hosted ephemeral runners.
  - Acquisition, build, scan, approval check and regression of candidate artifacts run there, behind a
    human approval enforced by GitHub.
  - The local host never runs a new artifact; doc 48 §2.4 alternative 1 stays in force locally.
- **Merge:**
  - The owner prefers to perform merges, with an effective impediment to merges by the agent.
  - Until that impediment exists, the agent merges only on a chat authorization tied to the SHA. That
    control is procedural (§3).
- **Unchanged:**
  - integrity, signing and provenance controls;
  - zero Critical and zero KEV without exceptions;
  - the full equivalence criteria;
  - the SIGN.R scope.
- **SIGN.3 is redefined** for the GitHub boundary (release plan A24A-SIGN.3).
- **Next:** only the minimal implementation path is presented; each step needs its own brief.

## 2. Measured starting point (2026-12-16)

- The agent acts on GitHub with the owner's gh OAuth token (scopes `repo`, `workflow`). GitHub cannot
  tell agent and owner apart.
- `main` ruleset:
  - active, 0 bypass actors;
  - 4 required checks;
  - required approving reviews 0.
- The repository is public and has 0 environments.

## 3. Residual risks of the privileged local environment (stated, not mitigated by isolation)

| Risk | Status |
|---|---|
| The agent is root-equivalent on the host (`docker`, `sudo`, `adm`, WSL interop) | present; no local control is enforced against it |
| Credentials of the owner stored on the host (today the gh token in the agent's user) can be read by the agent | present; a restricted token for the agent does not remove other owner credentials from the host. **2026-12-16 (§4):** the owner's gh credential was removed from WSL; the machine-account token is now stored there instead and is readable by every agent of the same Linux user |
| Through interop the agent can start Windows processes in the owner's session (browser, credential stores) [H, not executed] | present; prevention impossible without changing the host, so detection only (GitHub notifications, security log, audit of approvals and merges) |
| A restricted token is still the owner's identity: GitHub attributes its actions to the owner, and "prevent self-review" or reviewer rules cannot separate them | **resolved for GitHub on 2026-12-16** by the machine account (§4); GitHub now separates agent and owner actions |
| Local gate results are process control, never an execution approval | by design |

No document may describe the local host as isolated or the local gate as operationally validated.

## 4. A1 transition: shared automation identity (2026-12-16)

### 4.1 Decisions (owner)

- **A1:** one shared GitHub machine account (`payer-readiness-bot`) for the AWS, GCP and future Azure
  implementations of the product. The alternatives considered were a GitHub App (deferred: a long-lived
  private key on the same host, plus a token-minting helper) and a procedural model (nothing enforced).
- The machine account's global gh login replaces the owner's in WSL. The owner approves and merges in the
  browser.
- **Workflow-file changes:** the agent prepares the patch and the owner applies it.
- **Admin bypass:** none. A bypass needs a specific owner authorization.
- **`aws-campaign-run`:** stays without a required reviewer (owner decision for AWS).

### 4.2 GitHub documentation checks (D1–D4; official docs only)

| # | Result | Status |
|---|---|---|
| D1 | Fine-grained tokens cannot contribute to repositories where the user is a collaborator; a classic token is required. Workflow dispatch and re-run need the classic `repo` scope (no `public_repo` exception); the gh CLI 2.46 login also requires `read:org` and `gist` | confirmed |
| D2 | Machine accounts are permitted: at most one free machine account per person, the owner stays responsible | confirmed |
| D3 | Rulesets aggregate and the most restrictive rule applies; bypass across rulesets is not documented | inconclusive; avoided (one ruleset, no bypass) |
| D4 | Standard hosted runners are free in public repositories; artifact and cache storage is not stated as free for public repositories (limits: 500 MB artifacts on GitHub Free, 10 GB cache per repository) | partial; storage cost pending |

### 4.3 Configuration (owner-performed; verified read-only by the agent)

| Step | Result |
|---|---|
| T1–T3 | Machine account with 2FA; write collaborator on the AWS and GCP repositories only; `admin` and `maintain` false |
| T4 | Window agreed with the AWS session (paused at a safe checkpoint); 0 runs in progress in both repositories |
| T5 | Classic token with `repo`, `read:org` and `gist`, without `workflow`. The owner's gh login was removed. Verified: gh holds only the machine account; the git credential helper resolves to it; no `.git-credentials`, no token environment variables |
| T6 | `gcp-candidate`: reviewer owner, prevent self-review on, admin bypass off, `main` only, no secrets. AWS `aws-campaign` and `aws-publish`: prevent self-review on |
| T7 | `protect-main` in both repositories: required approvals 0 → 1, dismiss stale approvals on, approval of the most recent push on. A diff against the pre-change export shows exactly these 3 parameters changed. Every other control is kept: status checks in strict mode, conversation resolution, deletion and non-fast-forward rules, no bypass. AWS `protect-release-tags` unchanged. `current_user_can_bypass` is `never` for the machine account |

Note (2026-12-23): the owner's gh login of T5 was present again on the workstation and was removed the same day (doc 79 §5).

### 4.4 Negative tests (GCP only; `main` unchanged at `2981a8e`)

| Test | Result |
|---|---|
| N2: the machine account approves its own PR (#24) | refused: "Can not approve your own pull request" |
| N3: merge without approval (PR #25: 4/4 required checks green, 0 reviews, `REVIEW_REQUIRED`) | refused by `gh` and by the REST API (HTTP 405: "New changes require approval from someone other than the last pusher") |
| N4: push of a new, harmless, manual-only workflow file | rejected: a personal access token without `workflow` scope cannot create or update workflows |

- Both test PRs were closed unmerged and their branches deleted.
- With an empty commit, the `images` check fails closed by design ("change list unavailable or empty").

### 4.5 Divergence: approvals on PR #24 (origin indeterminate)

- PR #24 received two approvals attributed to the owner's account, at 21:22:06Z and 21:22:47Z. Between
  them, at 21:22:22Z, the same account re-requested its own review. No GitHub App was involved.
- The owner states they did not approve it.
- Read-only checks found no trace in the WSL command traces, the AWS session transcripts or token
  environment variables, and no Windows-side GitHub credential store at the checked paths.
- Owner decision: the origin is recorded as **indeterminate**, not attributed to the owner. Because of
  them, the N3 test was moved to a new PR (#25).
- **Owner confirmation (not an independent technical verification):** through an external checklist, the
  owner reviewed their credentials and sessions and confirmed four security checks. These include:
  - revocation of the old gh OAuth authorization;
  - revocation of the VS Code authorization;
  - replacement of the exposed token.

### 4.6 Residual risks (stated; none accepted by this record)

| Risk | Status |
|---|---|
| D5: through WSL interop the agent can reach the owner's Windows session | residual, not formally accepted; detection only |
| The machine-account token is stored in plain text (`hosts.yml`, mode 600) and is readable by every agent of the same Linux user | present; 90-day expiry |
| A shared identity reaches every product repository (blast radius: branches and PRs only; merges, workflow files and gated environments are blocked) | by design (A1) |
| A PR whose last push is the owner's needs an approval from someone else, and only the machine account can give it | present; no bypass without a specific authorization |
| D3 (bypass across rulesets) and D4 (artifact storage cost for public repositories) | pending |
| PR #24 approvals of indeterminate origin | open; see §4.5 |

No local isolation is claimed. The enforcement described here is GitHub's, not the host's.
