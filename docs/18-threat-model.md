# 18. Threat model (no-organization environment)

Status: 2026-12-11, written for Q-03 (no organization) and Q-10 (two projects). Updated 2026-12-16 (A24A-SIGN.R
R3): actor A7 and threats T-19 and T-20; A24A-SIGN.3-GH: T-21. Labels as in
document 03. Validation levels as in document 07 §4: **S** static/offline, **P** Terraform plan,
**M** policy analyzer, **A** real call outside a campaign, **C** only in a campaign. Nothing here
is validated beyond level S; every "A" is pending its gate.

## 1. Assets

| Asset | Where | Why it matters |
|---|---|---|
| Control mechanisms: watchdog job, scheduler, lease objects, registry, state, evidence | control project | they stop spend and record what happened |
| Terraform state (contains generated DB passwords [H: `random_password` stores the value in state]) | control state bucket | credential exposure; resource ownership |
| Evidence and price snapshots | control evidence bucket, repository | reproducibility of the article |
| GitHub → GCP trust (WIF provider) | control project | the only automated entry point |
| Campaign resources (Cloud SQL, Cloud Run, buckets) | campaign project | spend; synthetic data |
| Budget (USD 50 cumulative) | billing account | the experiment's limit |

## 2. Actors

| Actor | Capability assumed |
|---|---|
| A1 a pull request or fork workflow | can run code in GitHub Actions on non-`main` refs; never gets an OIDC token the provider accepts |
| A2 a compromised or buggy campaign workflow on `main` | holds deploy, run or cleanup SA tokens for its environment |
| A3 a buggy watchdog | holds the watchdog SA token |
| A4 a stale holder (paused process, old run) | holds a token and an outdated lease view |
| A5 a mistake by an agent in this repository | edits code, Terraform, policy, docs |
| A6 the owner's identity | Owner of both projects: out of scope of technical controls |
| A7 an agent process on the shared local host (WSL), for this or another implementation | runs as the same Linux user as every other agent; reads every file of that user, including the machine-account token (doc 54 §4.6); member of `docker`, `sudo` and `adm` [M, doc 48 §2.2] |

## 3. Threats, controls and validation

| ID | Threat | Actor | Control (mechanism actually supported) | Residual | Validation |
|---|---|---|---|---|---|
| T-01 | Token minted from a branch, fork or other repository | A1 | provider condition on numeric owner and repository IDs, `ref == refs/heads/main`, environment present (doc 12) | claim presence in environment jobs [H] | S (policy test); A at G-07 (negative exchanges) |
| T-02 | One workflow's token used for another SA | A2 | per-SA binding on `attribute.environment`; the provider condition admits each environment only from its listed workflow files (doc 12 §2) | GitHub environment protection is configured outside Terraform (G-07) | S (`tests/test_wif.py`, guardrails test); A at G-07 |
| T-03 | Deploy or run SA disables the watchdog (scheduler pause, job edit, IAM edit) | A2 | they hold no role in the control project except conditioned object access in the state/evidence buckets; no `setIamPolicy`, no Service Usage admin anywhere | conditions on object names [P] | S (policy checker + mutations); A at G-08 |
| T-04 | Deploy SA forges registry `expires_at` or labels so the watchdog never acts | A2 | watchdog hard age cap (default 6 h, guardrails variable) independent of registry and labels | delayed action up to the cap plus one interval; C1 on this path estimated at USD 4.52 ≤ 5.00 | S (`tests/test_watchdog.py`, `tests/test_estimate.py`) |
| T-05 | Cleanup deletes a permanent or foreign resource | A2, A5 | roles only in the campaign project; nothing permanent there; protected names; registry ∩ state ∩ labels cross-check; refusal on divergence | resource APIs accept no fencing token | S (cleanup tests); A at G-11 |
| T-06 | Two destructive actors at once (campaign destroy, cleanup, watchdog) | A2, A3, A4 | GCS lease with `ifGenerationMatch`; intent write before each destructive call; expiry never sufficient for takeover | pause between intent and call (bounded by `safety_s`) | S (lease tests); A at G-08 (real precondition) |
| T-07 | Service account key or HMAC key created | A2, A5 | no key admin permission anywhere; Terraform tests forbid key resources; audit lists keys | owner can create keys (no organization policy) | S; A at G-08 |
| T-08 | Privilege escalation through `actAs` (attach a stronger SA to a job) | A2 | deploy SA has `actAs` only on the three runtime SAs, granted per SA; runtime SAs hold no administrative permission | — | S; A at G-08 |
| T-09 | Public exposure (public IP on Cloud SQL, public bucket, `allUsers` invoker) | A5 | module defaults + Terraform tests + policy checker (no public members) | no organization constraint backs them | S; C1 audit |
| T-10 | Default compute SA with Editor used implicitly | A5 | explicit runtime SA asserted by tests; bootstrap removes the Editor grant | — | S; A at G-05 |
| T-11 | State tampering (other prefixes, history deletion) | A2 | prefix-conditioned object roles; versioning + soft delete; no `objects.delete` on `bootstrap/`, `guardrails/`; deletes only under own campaign prefix | conditions on object names [P] | S; A at G-08 |
| T-12 | Evidence deletion or rewrite | A2 | evidence bucket in control; `pdr-run` can create, not delete or overwrite (no `storage.objects.delete`); retention policy (unlocked until approved) | owner can remove an unlocked policy | S; A at G-08 |
| T-13 | Secret, token or identifier leak in logs, commits, evidence | A2, A5 | sanitizer with GCP patterns; repository check refuses project numbers, SA emails, keys, tokens; environment secrets masked by GitHub | new identifier shapes | S (tests) |
| T-14 | Cost runaway (forgotten resources, retries, scaling) | A2, A5 | max instances, timeouts, TTL, cost meter, watchdog, cleanup; budgets alert only | billing delay (hours) | S (simulation); A at G-11 |
| T-15 | Data exfiltration from the campaign project | A2 | synthetic data only; private IP; least privilege | **no VPC Service Controls** (needs an organization) | none: accepted residual |
| T-16 | Supply chain (images, actions, providers) | A5 | digests, actions by SHA, provider lock file with hashes, toolchain checksums, SBOM + scan | upstream images pinned by tag upstream | S |
| T-17 | Lost access to the account / projects without an organization | A6 | owner's account recovery; no organization-level recovery exists | yes | none |
| T-18 | A lease writer deletes the lease object (GCS overwrite requires `storage.objects.delete`, so every holder has it) to free it, or an old version is restored | A2, A3, A4, A5 | acquisition judges an absent lease from its newest noncurrent version (a live holder still blocks; fail-closed if history is unreadable); numbering continues; pending intent handed over; restored versions never adopted; versioning + soft delete keep the content (recovery, not prevention) | deletion is not prevented; an identity with lease write access can overwrite the record; a call issued between intent and deletion lands (no GCP resource API takes our fencing token, doc 23 §4); alternative store in ADR 0013 | S (`tests/test_lease.py` `DeletionThreatTest`, 13 tests); A at G-08 |
| T-19 | Elevation to root on the local host through WSL interop (`wsl.exe -u root`), independently of the `sudo` and `docker` groups, and reach into the owner's Windows session (browser, credential stores) | A7 | **none on the host.** The local host is not a trust boundary (doc 54). Candidate artifacts are never executed locally (doc 48 §2.4 alternative 1). Execution approval and candidate execution are intended to run on GitHub-hosted ephemeral runners behind an environment approval (SIGN.3-GH, not yet validated). GitHub-side controls separate the agent identity from the owner's (doc 54 §4) | **D5: residual, not accepted.** Detection only: GitHub notifications, security log, audit of approvals and merges | observed [M]: interop enabled (`/proc/sys/fs/binfmt_misc/WSLInterop`), no `[interop]` section in `/etc/wsl.conf`, `wsl.exe` on the agent's `PATH` (doc 48 §2.2). Hypothesis [H], never executed: the root path itself and the reach into Windows processes |
| T-20 | A signed authorization accepted with stage records of another artifact, build or scan, or with an unchecked layer list | A5, A7 | SG4 binds every SG1, SG2 and SG3 record to its exact subject. SG5 requires one consistent ordered layer list from every SG3 record and compares it with the image the daemon would run. Contract 1.2; 1.0 and 1.1 are refused (A24A-SIGN.R, doc 55) | approvals stay disabled; the verifier is trusted code on an untrusted host until SIGN.3-GH | S (adversarial tests, doc 55) |
| T-21 | An owner signature replayed in another run, attempt, repository, commit or artifact; a signature injected through the issue comment; a rolled-back or edited trust anchor on the runner | A5, A7 | The owner signs a run envelope bound to repository, workflow, run, attempt, commit, record, image, policy, nonce and validity (namespace `pdr-security-gate-run@v1`); comments are size-limited data, writer-only, after issuance, exactly one block; the anchor is read from the commit's git object with full history and a strictly increasing sequence; hardware signer keys only; in runner mode FIDO user presence and user verification are both required, read by a strict reader from the exact bytes `ssh-keygen` verified (the flags are signed; no released `ssh-keygen -Y verify` enforces them); UV does not prove a PIN specifically (A24A-SIGN.3-GH, its fix and option B, doc 56 §5) | inactive until the owner activates the workflow and commits an anchor; the hosted runner image is trusted; D5 residual, not accepted | S (synthetic tests, doc 56) |

## 4. Assumptions to falsify

- [H] IAM Conditions with `resource.name.startsWith("projects/_/buckets/<b>/objects/<prefix>")`
  are honoured for the storage permissions in the custom roles (listing is bucket-level, so
  `storage.objects.list` is granted without a prefix condition).
- [H] The `ref` claim is present in environment-scoped GitHub OIDC tokens.
- [H] Cloud Run uses the job's or service's configured SA, never the default one, once set.
- [H] Custom roles can hold every permission listed in `infra/iam/policy.json` (some permissions
  are not supported in custom roles).

Each assumption has a named test in doc 09 and is reported as PENDING VALIDATION until run.
