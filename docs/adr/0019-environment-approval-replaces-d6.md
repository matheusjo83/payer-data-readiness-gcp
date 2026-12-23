# ADR 0019: Candidate execution approved through GitHub environments bound to the exact image (B2); replaces D6

Status: **Accepted conditionally** (owner, 2026-12-16, after PR #33): effective only after the operational
validation of the pending requirements (doc 57 §4), including the limited D5 acceptance in §4, for the experiment
only. Owner choice of alternative B, B2 preferred, in the brief of 2026-12-16.
It authorizes **no** environment creation, workflow installation, approval enablement, candidate run or cloud
operation. Source: D6 reassessment (2026-12-16) and doc 56 §11.

## Context

D6 (doc 56 §5) required a FIDO hardware key (`sk-ssh-ed25519`, UP and UV attested, gate 1.5.0). The owner does not
want to buy hardware. Alternatives assessed at zero cost: (A) hardware key, kept; (B) GitHub environment approvals
bound to the image; (C) software Ed25519 key; (D) B plus C. C gives no protection under D5 (WSL interop lets a
root process on the owner's host read a software key) and would relax the hardware-only rule; D adds little.

## Decision

1. **Modality `github-environment`** of the runner trust anchor (`pdr.security-gate-runner-trust/1.1`) replaces the
   D6 requirement for the experimental scenario. The anchor states exactly one modality: `sshsig-sk` (hardware key,
   option B reader, kept as a future modality) or `github-environment` (approvers by login and numeric ID, no
   signers). Mixed anchors are refused (`modality_mismatch`). Each driver subcommand and SG4 accept only the
   evidence of the anchor's modality: **no automatic fallback** between modalities.
2. **Workflow v2, B2** (template `candidate-v2.yml`): job `build` (environment `gcp-candidate-build`) runs SG0-SG3
   and the record and outputs the image ID and the artifact digest (SHA-256 of the record's canonical artifact
   section); job `execute` (`needs: build`, environment `gcp-candidate`, `actions: read`) **rebuilds** on its own
   runner (no image transfer), refuses unless the rebuild has the same image ID and artifact digest
   (`rebuild_divergent`), reads the run's approval history and passes it to SG4 through SG5, then runs exactly the
   gated image (pull never, network none). B1 (artifact transfer) is not implemented.
3. **Binding**: the owner approves `gcp-candidate` with the comment
   `approve <image ID> run <run ID> attempt <run attempt>`. SG4 passes only when exactly one approving entry for
   that environment carries this exact comment and its user is an anchor approver by login **and** ID; any
   rejection, any entry from another user, ambiguity, a malformed or oversized listing, or an unavailable listing
   refuses. The record names the principal `environment-approval@github-environment`.
4. **Fail closed**: every missing or divergent value refuses; the committed policy keeps approvals disabled.

## Requirements set by the owner, and how far they are shown

| Requirement | Offline (this change) | Still to show on a real run (needs authorization) |
|---|---|---|
| The API lets the job verify approver identity, environment, run, attempt and the comment bound to the digest | listing fields per the documentation (`environments`, `state`, `user` login/ID, `comment`); the run comes from the URL; the attempt and image are bound **through the comment**, not by an API field | whether `GITHUB_TOKEN` with `actions: read` may read the endpoint [H]; that the comment is the one typed at approval [H] |
| An earlier approval cannot be reused in another attempt or run | another attempt or run needs another comment (tests); the image ID is known only after this run's build | whether a re-run pauses for a new approval [H]; if it does not, it refuses (no matching comment) |
| The rebuild has the same cryptographic identity and the gates check what runs | equality of image ID and artifact digest enforced; SG5 checks the local image ID and runs it by ID | reproducibility of a real build (R0 pipeline, timestamps, base digests) [H]; if not reproducible, B2 refuses every run and B1 is presented before implementation |
| Any divergence or incomplete evidence refuses | tests for each case | — |

## 4. D5: proposed limited acceptance

Proposed, for the owner to accept or not: D5 (a compromised owner host could use the owner's browser session to
approve) is **accepted only for this experimental scenario** (synthetic data, no cloud credentials in the
workflow, no secrets, no id-token), and only after the controls above are shown on a real run. It is **not**
equivalent to hardware-key protection: with B, GitHub (account, session and environment protection) is the only
trust root; the hardware key added a physical presence the host cannot produce. Any change of scenario (real
data, cloud credentials, other repositories) revokes this acceptance.

## Preserved

SG0-SG5 and policy 1.2.1 (approvals disabled); rulesets on `main`; required reviewers with prevent self-review
and no admin bypass; `main`-only runs; no secrets or id-token; anchor on `main` with full history, rollback and
identity checks; rules C1-C8 (v2 adds C9 and the second environment); the SSHSIG/run-envelope path and the
`sk_flags` reader, unused while the anchor states `github-environment`.

## Reuse across clouds

The modality, the approval check and the workflow shape are GitHub-native and provider-neutral; AWS and Azure
implementations reuse them with their own environment names (EEF premise).

## Consequences

Owner steps, each under its own gate: accept this ADR; create the environment `gcp-candidate-build` (required
reviewer, prevent self-review, no admin bypass, `main` only); commit the anchor; install v2 over `candidate.yml`
(C8); enable approvals in the policy; authorize a first run naming the candidate.

## Owner decision of 2026-12-23: residual risk of V2.3

Criterion V2.3 (doc 57 §4) was **not passed**: after a re-run, the GitHub API lists only the current attempt. The owner accepts the
residual risk, **only within the experimental model of this ADR** (§4). The gate ignoring an earlier approval that is listed next to the
current one is shown offline, not on GitHub. Criterion V2.5 covers this for future runs. Details: doc 79.
