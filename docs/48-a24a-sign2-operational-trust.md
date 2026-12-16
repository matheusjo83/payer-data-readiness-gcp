# 48. A24A-SIGN.2: operational trust of the Security Gate (offline)

Status: **implemented offline and tested with fixtures. Approvals stay disabled. No trust root, rollback
state or protected verifier is installed. Nothing has been validated operationally.**

Owner authorization A24A-SIGN.2 (2026-12-15) covers the consolidated minimum scope of
`sign2-scope-consolidated.md`: blockers B1–B4 and items A–H. B5 was closed in SIGN.1.3.

During the work the owner decided the operational boundary (§2.4) under the option **"neutral now, decide
later"**:
- everything that serves any boundary model is implemented offline;
- SG5 keeps blocking;
- the boundary decision becomes a mandatory precondition of SIGN.3.

What did not happen:
- No key, real or personal, was created, read or used.
- Nothing was installed: no sudo, no write to `/etc`, `/usr/local` or `/var/lib`, no system user, no group change.
- No container, build, pull, scan, extension, campaign or cloud operation ran.
- No billing query was made. Authorized cloud cost: USD 0.00 (measured: no cloud call).

Builds on docs 45 (SG0–SG5) and 46 (SIGN.1).

**Versions**
- Implementation: **1.2.0**.
- Stage contract `pdr.security-gate/1.0`: unchanged.
- Policy `pdr.security-gate-policy/1.0`: version **1.2.0**, evolved additively. The CI judge, which runs the base commit's validator, accepts it (§13).
- Authorization contract: **`pdr.signed-authorization/1.1`**. 1.0 is refused.
- Trust configuration: **`pdr.security-gate-trust/1.1`**. 1.0 is refused.
- New contracts:
  - `pdr.security-gate-trust-state/1.0`;
  - `pdr.security-gate-verify-request/1.0`;
  - `pdr.security-gate-verify-response/1.0`.

## 1. What changed, in one table

| Item | Module | What it guarantees offline |
|---|---|---|
| B1 | `authorization.py`, `sg4_approval.py` | The signed record binds SG0–SG3 results by SHA-256 and status. A missing, extra, altered, failed, other-policy or other-subject record blocks. |
| A | `source.py` | Untrusted bundle storage indexed by image ID. Strict layout and limits. Integrity comes from the signature, never from the location. |
| C | `verifier.py`, `verifier_entry.py` | A decision package that uses only the standard library. Identity is the bundle hash. It runs isolated (`-I -S -E`) and refuses foreign modules or paths, an unpinned interpreter and a divergent bundle. The clone never decides a pass. |
| B4 | `oci_identity.py` | Exact manifest and platform identity from the Engine API (`?manifests=1`), read twice. Otherwise `manifest_unverifiable`. |
| D + B2 | `protected_file.py`, `strictjson.py`, `trust.py` | Root-owned chain read with no symlink, through `dir_fd` and `O_NOFOLLOW` and from the same descriptor. Strict JSON. Schema 1.1 with a single policy pin. |
| E = B3 | `rollback.py` | Monotonic sequence and kept revocations and supersessions, in a separate state. Atomic update under a lock. |
| F | `trust.py` | `ssh-keygen` pinned by path, hash and version, executed from its checked descriptor. Empty environment and a private 0700 work root. |
| G | `policy.py`, `guard.py` | Per-tool, per-action, per-purpose grants of at most 24 h, from the **pinned** policy only. Network only for pull and db-update. Pinned Grype DB snapshot. |
| H | `authorization.py` | `summary <record.json>` CLI built from the exact bytes. No signing or enabling CLI. |
| SG5 | `guard.py`, `sg5_preexec.py` | In production the guard asks only the protected verifier. Today it blocks with `trust_root_not_configured`. |

## 2. Trust model

### 2.1 Principals

| Principal | Can | Trusted for |
|---|---|---|
| Owner | Hold the approval key outside the session, sign records, install root-owned files | Signing; installing the trust root, the state and the verifier (SIGN.3) |
| Agent (uid 1000) | Write the clone, run processes as itself, talk to the Docker daemon | Nothing that decides a pass |
| Docker daemon (rootful) | Run anything as root on the host | Image identity reports (assumed, §16) |
| Kernel and filesystem | Enforce ownership and modes | Ownership checks |
| CI (GitHub Actions) | Run the base commit's judge on the merge commit | Static judgement only, no secrets |

### 2.2 The fact that frames everything

The agent's user is in the `docker`, `sudo` and `adm` groups (static inspection, measured). The daemon is
rootful and its socket is `root:docker`. So the agent is **root-equivalent**: through the daemon it can
mount `/` into a container and rewrite any root-owned file. That includes the trust configuration, the
state and the installed verifier.

**Root ownership alone therefore does not protect anything against this agent.** The SIGN.2 checks
(ownership chain, hashes, pins, isolation) are necessary. They are sufficient only once the agent loses
root-equivalence, which needs the boundary decision of §2.4. That is why approvals stay disabled and why
this document never calls a control "operationally validated".

### 2.3 Classes of attack addressed (offline)

The agent or a PR could try to:
- write an approval;
- replace the policy, the trust configuration, the verifier, the interpreter or `ssh-keygen`;
- restore an older configuration;
- remove a revocation;
- race a file or binary replacement;
- shadow a module;
- move an image tag;
- substitute a platform or manifest;
- widen a tool grant.

Each class has an adversarial test (§14).

The classes that need the agent **not** to be root-equivalent are named as such in §16.

### 2.4 Operational boundary: alternatives (decision deferred to SIGN.3, owner's choice)

1. **Stop at SIGN.2.** Keep the gate as a preventive, offline-tested control and never enable real
   approvals on this host.
   - Cost: none.
   - Consequence: G-14, S-02B and A-24b stay blocked on images.
2. **Separate runner user plus launcher (recommended to evaluate first).**
   - Execution moves to a dedicated system user. The agent loses `docker` (and `sudo`) membership.
   - Containers are started only through a root-owned launcher, which calls the protected verifier and runs the exact approved ID with `--pull=never --platform`.
   - Cost: host reconfiguration by the owner, and a launcher to implement (new brief).
   - The verifier needs read access to the Engine API, so it runs on the launcher's side.
3. **Gate as process control only.**
   - Keep the current host.
   - Accept that the gate stops honest mistakes and supply-chain surprises, but not a malicious agent.
   - Approvals could be enabled with that limit stated.
   - This document does **not** present that as equivalent to alternative 2.

Until the owner chooses:
- SG5 blocks;
- no installation happens;
- the refusal "runner in the `docker` group" from the consolidated scope is **not** coded. Its form depends on the alternative: under 2 the verifier itself needs the socket.

## 3. Protected verifier (item C)

**Bundle**
- `verifier.BUNDLE_FILES`: 19 files, standard library only.
- Identity: `bundle_sha256` over the sorted `(path, file SHA-256)` pairs.
- The value at this commit is in `docs/evidence/a24a-sign2/gate-identity.json`.
- The trust configuration pins exactly one bundle (`verifier_pin`); earlier ones are listed as `superseded_verifiers`.

**Installation (§12, not executed)**
- Location: `/usr/local/lib/pdr-security-gate/<version>/tools/...`.
- Invocation: `<pinned interpreter> -I -S -E <copy>/tools/security/gate/verifier_entry.py`.
- Request on stdin (`pdr.security-gate-verify-request/1.0`): reference, entry point, policy bytes and source root.
- Response on stdout (`…-verify-response/1.0`): status, reason codes, approved identity, `verifier_sha256` and trust identity and sequence.

**Inside the verifier, `self_check` refuses** (each refusal has a test):
- a non-isolated interpreter (`interpreter_not_isolated`);
- a `sys.path` entry or loaded module outside the bundle and the standard library (`foreign_path`, `foreign_module`);
- an interpreter that differs from the pinned path and hash (`interpreter_divergent`);
- a bundle that differs from the pin (`verifier_divergent`).

**Then `decide`:**
1. Accepts the policy bytes only if they are the pinned policy (`policy.load_pinned`).
2. Reads the authorization source (§4).
3. Resolves the reference and the OCI identity through the Engine API (§5).
4. Runs SG5 with SG4 inside it.

**On the clone side, `invoke`:**
- runs nothing unless the installed entry sits in a root-owned chain (`verifier_not_installed`, `verifier_unprotected`);
- executes the pinned interpreter from its checked descriptor, with an empty environment, `cwd=/` and a 120 s timeout;
- treats any doubt as a block: a malformed response, a non-zero exit with a pass, or a hash other than the pin;
- in `guard.require_image`, maps every exception to `verifier_failed`.

**Today:** nothing is installed, so `invoke` returns `verifier_not_installed`. Before that, the guard blocks earlier with `trust_root_not_configured`.

## 4. Authorization source (item A) and stage records (B1)

**Bundle layout**

```
<source_root>/auth-<32 hex>/record.json
                           record.json.sig
                           evidence/{sbom,conventional_scan,compiled_scan,provenance}.json
                           stages/SG0..SG3/<sha256>.json
```

**Constraints**
- Only these regular files, with no symlinks and no extra entries.
- Each stage file is named by its own hash.
- Limits: 256 bundles, 256 MiB in total, 16 MiB per evidence file, 64 KiB per record.

**Lookup**
- A lookup by image ID, kind and entry point must find **exactly one** bundle.
- Reason codes:
  - `approval_absent`: no bundle matches;
  - `authorization_ambiguous`: more than one matches;
  - `source_malformed`: the layout or limits are broken;
  - `authorization_source_unavailable`: the source cannot be read.
- The default root `~/.local/share/pdr-security-gate/authorizations` is **untrusted storage**: the signature decides.

**Stage records (contract 1.1, `evidence.stages`)**

Each of SG0–SG3 is one of:
- `{status: "pass", results_sha256: [...]}`, sorted, unique, at most 64;
- `{status: "not_applicable", justification: <code>}`.

SG4 re-reads each record and checks:
- the hash set (`stage_record_mismatch`);
- each record's status (`stage_not_passed`);
- its policy (`stage_policy_mismatch`);
- its subject:
  - SG3: image, manifest, config and platform;
  - SG0: each gated component (`stage_subject_mismatch`);
- that coverage is complete (`stage_coverage_incomplete`).

Effect:
- SG4 again reports `stage_not_passed` and `stage_record_mismatch`, which R3 had and SIGN.1 lost (R4 regression).
- A signature never turns a failed stage into a pass.

**Not-applicable stages**
- A stage may be not applicable only with a code listed for that kind in the trusted policy's `stage_requirements`.
- SG4 then **re-derives** the code from the facts in the record:

| Code | Condition |
|---|---|
| `no_gated_components` | the artifact has no component |
| `build_precedes_image` | kind `build` only |
| `prebuilt_image_pinned_in_policy` | the image ID is in `prebuilt_images` |

- Policy validation rejects any waiver of SG1 or SG3 for execution, test or publication.
- A policy without `stage_requirements` blocks with `stage_requirements_absent`.

## 5. OCI identity (B4)

**Engine API facts** (measured by static GET, read-only, on this host)
- `GET /v{api}/images/{id}/json?manifests=1` (API ≥ 1.48) returns:
  - the index `Descriptor`;
  - `Manifests[]` with `Kind`, `Available` and `Descriptor.platform`;
  - `RepoDigests`, `RootFS` and the platform of the inspect view.
- The CLI does not request manifests, so the client speaks HTTP over the Unix socket directly:
  - GET only, fixed paths;
  - a 4 MiB response limit;
  - `DOCKER_HOST` ignored.

**Resolution, by store**
- **containerd index:** exactly one `Kind: image` manifest for the authorized platform. It must be `Available` and equal to the authorized manifest. Attestations are ignored.
- **containerd single manifest:** the image ID is the manifest and its platform must match.
- **classic store:** the image ID equals the config digest, and `RepoDigests` contains the authorized manifest. Otherwise `manifest_unverifiable`; a local build without a registry digest is unverifiable.

**Layers**
- When the inspect view's platform is the authorized one, `RootFS.Layers` must equal the SG3 `diff_ids` (`layers_mismatch`).
- For another platform, the manifest digest is the binding.

**Second inspection**
- `resolver()` inspects twice. The second result must resolve identically, with equal `RootFS` and `Descriptor`; otherwise `artifact_changed_or_removed`.
- Execution uses the exact ID with `--pull=never --platform` (`run_argv`, unchanged from doc 46).

**Never:** no pull, no tag fallback, no CLI or `PATH` lookup.

## 6. Trust configuration (items D, B2)

**Reading** (`protected_file.read`)
- Absolute normalized path.
- Each component is opened with `O_NOFOLLOW` relative to its parent descriptor.
- Every directory and the file must be owned by root (or the test owner), with no group or world write.
- The file must be a regular file.
- Bytes are read from the checked descriptor. A replacement or change during the read is detected by re-stat (`replaced_during_read`).
- The clone and `/tmp` are forbidden roots.

**Parsing** (`strictjson`)
- ASCII only, no duplicate keys, no floats or NaN, at most 64 KiB.

**Schema 1.1**
- Header fields: `identity`, `version`, `sequence`, `issued_at`, `mode`, `enabled`.
- `signers`:
  - 1–8 entries;
  - a key is never also revoked;
  - unique principal-key pairs.
- `revoked`: `{authorizations, signer_keys, images}`, sorted and unique.
- A **single** `policy_pin`, plus `superseded_policies`. The active pin is never also superseded.
- A single `verifier_pin`, plus `superseded_verifiers`.
- `interpreter`: path and hash.
- `ssh_keygen`: path, hash and version ≥ 8.9.
- `work_root`.

**Outcomes**
- Absent: approvals are disabled.
- Present but invalid, unprotected or inconsistent with its state: fail closed with a code.
- A test configuration (`mode: test`, `*.invalid` principals) is refused in production.

## 7. Rollback protection (item E, B3)

**State file** (`pdr.security-gate-trust-state/1.0`)
- Location: `/var/lib/pdr-security-gate/state.json`, separate from the configuration and root-owned.
- Contents:
  - trust identity;
  - configuration hash;
  - sequence;
  - active pins;
  - every revocation and supersession seen.

**Load check**

| Condition | Code |
|---|---|
| no state | `trust_state_absent` |
| identity, hash or pins differ at the same sequence | `trust_state_inconsistent` |
| lower sequence, or a revocation or supersession missing | `trust_rollback` |
| higher sequence than the state | `trust_state_behind` (the update was not completed) |

**Update** (`rollback.advance`, a human step in SIGN.3)
1. Exclusive `flock`.
2. Transition check: strictly higher sequence, and nothing seen may disappear.
3. Write an `O_EXCL` temporary file, `fsync`, `rename`, then `fsync` the directory.
4. Initialization must be explicit.

An interrupted update keeps the old state whole. The gate then blocks with `trust_state_behind` until the
update is repeated.

**Limit:** root (or a root-equivalent agent) can reset the state (§2.2, §16).

## 8. Trusted ssh-keygen (item F)

**Pin and check**
- No `PATH` lookup.
- The configuration pins the absolute path, SHA-256 and version.
- The chain must be root-owned. The binary is opened with `O_NOFOLLOW`, hashed from the descriptor, and executed as `/proc/self/fd/N` with `pass_fds`.
- A replacement after the check runs the checked binary, never the replacement (tested). The next call then fails `executable_divergent`.

**Run environment**
- `PATH=/nonexistent` and `LANG=C`.
- No `SSH_AUTH_SOCK`, `LD_*` or `PYTHON*` variables.
- `HOME` is a private 0700 directory under the configured `work_root`, never `TMPDIR`. Files are created with `O_EXCL | O_NOFOLLOW` and removed afterwards.
- Timeout 30 s.

**Success** requires exit 0 **and** a `Good …` line. Exit 0 alone is no longer accepted.

## 9. Tool grants (item G)

**Prerequisites** for `require_tool_image(reference, action, purpose=…)`:
- the policy is trusted **and** is the trust configuration's single pin; a merged but unpinned policy is not enough;
- the reference is pinned by digest in `tool_images` and listed in `tool_authorizations`.

**Grant rules**
- **Exactly one** grant matches reference, action and purpose.
- Its window holds at most 24 h, with no expiry.
- Its platform equals the tool's.
- Network access only for `pull` and `db-update`. `tool-execution` never has network.

**Vulnerability scans**
- A vulnerability-scan execution grant pins a DB snapshot (`sha256`, `built`).
- The DB supplied at run time must match the pin.
- It must not be older than the policy's execution limit (24 h).

**Actions**
- Five separate actions: `pull`, `tool-execution`, `db-update`, `artifact-read`, `result-publication`.
- `artifact-execution` is never a tool action.

**Committed policy:** `tool_grants: []`, so every tool use blocks. Static inspection needs no grant.

## 10. Human review (item H)

`python3 -m tools.security.gate.authorization summary record.json` prints the human summary of the exact
bytes. The summary covers:
- the hash;
- kind, purpose and entry points;
- identity and platform;
- policy and verifier;
- evidence and stage records;
- validity;
- limits.

The owner then:
1. compares the summary with `sha256sum`;
2. signs outside the session (doc 46 §8).

The repository has no signing or enabling CLI. The verifier response prints the effective scope.

## 11. Evidence

`docs/evidence/a24a-sign2/` contains 6 files. They were produced by `tools/security/gate/evidence_sign.py` through
`safe_publish`. The SIGN.1 directory `docs/evidence/a24a-sign1/` is kept as published from `00a0fde`.

| File | Class | What |
|---|---|---|
| `gate-identity.json` | static | Contracts, implementation 1.2.0, verifier bundle hash (not installed), policy summary, production locations (all absent). |
| `crypto-local.json` | crypto-local | 12 cases with disposable keys and a test trust configuration plus its state. Valid pass; tampered record, namespace, rotated key, SBOM, missing stage, failed stage, ssh-keygen pin, kind, no trust root, old configuration and absent state all block. |
| `simulated-sign2.json` | simulated | OCI resolution on synthetic documents; production guard decisions; the verifier entry run from a temporary copy, isolated and not isolated. |
| `provenance.json`, `MANIFEST.json`, `SANITIZATION-REPORT.json` | — | Sources with hashes, classes and sanitization (0 replacements). |

Two evidence classes are empty: operational validation (none) and real approvals (none).

## 12. SIGN.3 installation and update procedure (documented, NOT executed)

**Precondition:** the owner's decision on §2.4.

The steps below assume alternative 2. Every command is the owner's, run outside the agent's session.

1. **Approval key:** hardware token recommended, separate from GitHub keys (doc 46 §8).
2. **Verifier:**
   - copy `BUNDLE_FILES` from the reviewed merge commit to `/usr/local/lib/pdr-security-gate/<version>/` as root: `0755` directories, `0644` files;
   - check `bundle_sha256` against the published value.
3. **Trust configuration:**
   - write `/etc/pdr-security-gate/trust.json` (schema 1.1, `mode: production`, `sequence: 1`) as root, mode `0644`;
   - set its pins from the merge commit (policy, verifier), the interpreter (`/usr/bin/python3.14`) and `ssh-keygen` (`/usr/bin/ssh-keygen`), each by path and SHA-256;
   - set `work_root` to a root-owned directory writable only by the runner identity.
4. **State:** run `rollback.advance(<dir>, <bytes>, initialize=True)` once, as root, with `/var/lib/pdr-security-gate` (`0755`, root).
5. **Update** (any change to the configuration):
   - raise `sequence`;
   - keep every revocation and supersession;
   - move the old policy or verifier pin into `superseded_*`;
   - install the file;
   - run `advance` (not `initialize`).
   - If `advance` is interrupted, repeat it; the gate blocks meanwhile.
6. **Enable approvals:** a reviewed PR sets `approval.enabled: true`, then pin that policy (step 5). This is a separate decision.

**Reset by root:** deleting the state is a reset. It must be logged by the owner, and it is not a normal operation.

## 13. Contracts, versions and CI compatibility

- The stage contract is unchanged.
- The policy changes are additive:
  - `stage_requirements`, `prebuilt_images` and `tool_grants`;
  - two tool actions.
- Main's 1.1.0 validator accepts policy 1.2.0 (measured locally: base-commit images judge on a simulated merge, `static_evaluation_completed`).
- Authorization 1.1 and trust 1.1 replace 1.0. Both 1.0 versions are refused with a code. Nothing at 1.0 was ever used for a real approval: approvals were never enabled.
- Workflows: unchanged.

## 14. Tests

**Files**
- New: `tests/test_security_gate_sign2.py`, 35 tests. It covers the adversarial list of the brief not already covered elsewhere.
- Updated to the new API, with each scenario's intent kept: `tests/test_security_gate_signing.py` (SIGN.1's 30 adversarial tests plus units) and `tests/test_security_gate.py`.

**Brief scenario → tests**

| Brief scenario | Tests |
|---|---|
| stage missing / altered / failed / N-A without justification | `StageBinding` 02–05 |
| source unavailable / conflicting | `Source` 08–09 |
| configuration duplicated / malformed / oversized | `ConfigurationReading` 10–11 |
| symlink in file or ancestor; replacement during read | 12–13 |
| old configuration or policy; revocation removed | `Rollback` 15–17 |
| state absent / inconsistent; interrupted update | 18–19 |
| candidate verifier; malicious import; divergent interpreter | `ProtectedVerifier` 20–21 |
| divergent or replaced ssh-keygen; TMPDIR | 22–23; `ContractUnits.test_verifier_environment_is_isolated` |
| manifest, platform or layers divergent; unverifiable; API unsupported; ambiguous; change between inspections | `OciIdentity` 24–27 |
| unauthorized tool; expired grant; expired DB | `ToolGrants` 28–30; signing test 23 |
| approvals disabled; no trust root | `Integration` 32; signing tests 29–30 |

**Mechanics**
- Ownership is simulated by temporary directories that stand for the root-owned chain (`owner_uid` = test user).
- The Engine API client is tested against a synthetic Unix socket server: GET only, and `DOCKER_HOST` ignored.

## 15. Acceptance matrix

Status categories:
- **Offline**: implemented offline;
- **Fixtures**: tested with fixtures;
- **Operational**: validated operationally;
- **Human**: pending human configuration;
- **Blocked**: blocked.

| Item | Offline | Fixtures | Operational | Human | Blocked |
|---|---|---|---|---|---|
| B1 stage records | yes | yes | no | — | no |
| B2 strict trust parsing | yes | yes | no | trust file (SIGN.3) | no |
| B3 rollback | yes | yes | no | state initialization (SIGN.3) | no |
| B4 OCI identity | yes | yes (synthetic docs and socket) | no | — | no |
| A source | yes | yes | no | source directory | no |
| C protected verifier | yes (package plus entry) | yes (temporary copy) | no | installation (SIGN.3) | **yes, by the §2.4 boundary decision** |
| D protected reading | yes | yes (simulated owner) | no | root-owned chain | no |
| E rollback = B3 | yes | yes | no | as B3 | no |
| F ssh-keygen | yes | yes (system binary pinned) | no | pin in trust file | no |
| G tool grants | yes | yes | no | grants via reviewed PR plus pin | no |
| H human review | yes | yes | no | owner signs | no |
| SG5 integration | yes | yes | no | all of the above | **yes: blocks by design until SIGN.3** |

## 16. Limits still present

- **Root-equivalent agent (§2.2).** While the agent is in `docker` or `sudo`, it can rewrite every root-owned file: trust, state, verifier, interpreter, `ssh-keygen`. No check here is a defence against that. The fix is §2.4, not code.
- **Daemon trusted.** The Engine API's identity report is believed. A compromised daemon defeats B4.
- **Host clock trusted** (doc 46 §7).
- **No single-use, quorum or Sigstore.** Each was postponed by the brief.
- **Grype DB update over the network:** not implemented (postponed).
- **The state can be reset by root** (§12).
- **No compensating control is equivalent.** There is no GCP organization (Q-03). Nothing here replaces IAM Deny or organization policies, and nothing claims to.

## 17. Effort

See `docs/collaboration/effort.md` (A24A-SIGN.2).

## 18. A24A-SIGN.2.1 review (2026-12-15) and boundary decision

- PR #17 was merged as `73ce395` at the authorized head `67d9450`. Tree equal, history linear, `main` ci green.
- **Test reconciliation [M]:**

| Run | Collected | Passed | Skipped | Expected failures | Unexpected failures |
|---|---|---|---|---|---|
| Base `36905c1` | 1066 | 1055 | 10 | 1 | 0 |
| Head, local | 1101 | 1092 | 8 | 1 | 0 |
| Head, CI | 1101 | 1090 | 10 | 1 | 0 |

  - Net delta +35: 0 removed, 35 added in `test_security_gate_sign2`; R3 (60) and SIGN.1 (38) unchanged in number and names.
  - The 2 extra CI skips need git history that is absent from the shallow checkout.
- **`test_20` rework:**
  - The first CI run failed on Python 3.13: the planted `base64` was never imported there.
  - Fixed in `67d9450` with a planted `sitecustomize`, which `site` always imports without `-S`.
  - About 5 min, including one CI cycle.
- **WSL interop.**
  - *Static observation [M]:* `/proc/sys/fs/binfmt_misc/WSLInterop` is `enabled`, `/etc/wsl.conf` has no `[interop]` section, and `wsl.exe` is on the agent's `PATH`.
  - *Hypothesis, not executed:* with interop the agent can obtain root through `wsl.exe -u root`, independently of the `sudo` and `docker` groups. §2.2 therefore also holds without those groups. Alternative 2 needs interop and the `/mnt/c` automount disabled for the agent.
- **Boundary alternatives** (proposal in the SIGN.2.1 report):
  - the three of §2.4;
  - a category B: a dedicated WSL distribution for the agent, without `sudo`, interop or automount, with the launcher and verifier installed by the owner. Distributions share the WSL2 VM kernel;
  - a category C: a separate host.
- **Owner decision (A-24b brief):** alternative 1 is adopted temporarily. Alternative 2 + B is a SIGN.3 candidate and is **not authorized**.
- **Mandatory before any real enablement** (backlog A24A-SIGN.R; implemented offline on 2026-12-16, doc 55):
  - re-check the subject of the SG1 and SG2 records;
  - verifiable layer handling when there are several SG3 records.
