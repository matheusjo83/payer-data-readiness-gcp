# 54. Trust boundary: direction after A24A-HIST (decision record)

Status: direction approved conceptually by the owner (2026-12-16). Nothing is implemented. Tokens,
rulesets, environments, workflows, host and gate are unchanged. Approvals stay disabled; the local gate is
not enabled. This record supersedes the boundary alternatives B and C of doc 48 §18 as candidates. The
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
| Credentials of the owner stored on the host (today the gh token in the agent's user) can be read by the agent | present; a restricted token for the agent does not remove other owner credentials from the host |
| Through interop the agent can start Windows processes in the owner's session (browser, credential stores) [H, not executed] | present; prevention impossible without changing the host, so detection only (GitHub notifications, security log, audit of approvals and merges) |
| A restricted token is still the owner's identity: GitHub attributes its actions to the owner, and "prevent self-review" or reviewer rules cannot separate them | present until an independent identity exists |
| Local gate results are process control, never an execution approval | by design |

No document may describe the local host as isolated or the local gate as operationally validated.
