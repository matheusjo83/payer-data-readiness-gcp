# 46. A24A-SIGN.1: authenticity of security-gate authorizations (offline)

Status: **implemented offline; approvals stay disabled; no trust root configured.** Owner authorization
A24A-SIGN.1 (2026-12-15) chose SSH signatures under human control, combined with a trusted origin for the
policy, the verifier and the trust configuration. Nothing here enables a real approval. The owner's key
was not created, read or used. No image, extension, campaign or cloud operation ran.

Builds on doc 45 (Security Gate 1.0.0, A-24a-R3). Implementation version **1.1.0**. Stage contract
`pdr.security-gate/1.0` is unchanged. Policy `pdr.security-gate-policy/1.0` moves to version **1.1.0**,
evolved additively (§4). New contracts: `pdr.signed-authorization/1.0` and
`pdr.security-gate-trust/1.0`.

## 1. Requirements R1–R6 (recovered)

Origin: the A-24a-R3.1 review. They are listed in the A24A-SIGN proposal written outside the repository
on 2026-12-15 (`a24a-sign-proposal.md`, "Mandatory requirements"). The R3.1 report listed five
requirements in its item 10 and all six in its item 11. R6 is the proposal's own text, "Revocation list
in the trusted policy (an approval ID or image ID revoked before its expiry)". It needed no new decision.

| Req. | Content (proposal) | Acceptance criteria | Implementation | Tests |
|---|---|---|---|---|
| R1 | SG5 re-checks the DB age at execution time against a policy bound, besides the approval expiry. | No execution once the DB is older than `max_age_hours_at_execution` (24 h), even with an unexpired authorization. Effective validity is the earliest of the authorization, DB, policy-pin and signer bounds. | `sg4_approval.verify` (time block); policy `vulnerability_db.max_age_hours_at_execution` | signing 15, 16 |
| R2 | The approval binds the platform and manifest digest; SG5 runs with `--platform` and checks that the index still resolves to that manifest. | The record carries index, manifest, config and platform. SG5 returns an `ApprovedImage` (ID and platform). Callers pass `--platform` and `--pull=never`. A missing, divergent or unverifiable manifest blocks. | `authorization.py` (artifact), `sg5_preexec.py` (resolver, `ApprovedImage`, `run_argv`, `platform_args`), callers | signing 19–22; harness and matrix flags |
| R3 | Tool images are admitted only from the trusted policy. | A restrict-only (candidate) policy never authorizes a tool. Each tool action (pull, tool-execution, db-update) needs an explicit grant. Running the analyzed artifact is never a tool action. | `guard.require_tool_image(ref, action)`, `guard.require_pull`, policy `tool_authorizations` and `pull_authorizations` (empty) | signing 23 |
| R4 | The approval binds the SBOM, the scan records and the SG1 result by hash, plus the signer identity and the signature time. | Any altered or missing evidence invalidates. Scanner versions and DB identity must match. Scans are re-evaluated (Critical and KEV block even when signed). SG1 must be `pass` under the same policy. | `sg4_approval._evidence`; record `evidence`, `signer`, `issued_at` | signing 8–10, 9 (policy) |
| R5 | A trusted time source, documented. | §7: UTC host clock, read twice, no backwards step or jump; future and invalid dates refused; the record never supplies the trusted time. | `clock.py` | signing 17, 18 |
| R6 | A revocation list in the trusted policy (approval ID or image ID). | A revoked authorization or image blocks before its expiry. | policy `revocations.{authorizations,images}`; trust configuration `revoked_authorizations` and `signers[].revoked` | signing 4, 5 |

## 2. Threat model

Classes of adversary:
- **(a) Accidental error.** A wrong file, stale DB, wrong platform or expired record.
- **(b) Detectable tampering.** Any change to a signed or hashed input.
- **(c) An agent with repository access.** Commits, pull requests and branches.
- **(d) An agent running as the same OS user.** It can edit the clone, run processes and change user files.
- **(e) Host compromise.** Root or a daemon administrator.

| Scenario | Defense | Holds against | Does not hold against |
|---|---|---|---|
| Agent writes an approval for itself | The agent has no key accepted by the trust configuration. Signing needs the owner's key outside the session. The verifier accepts only signers in the root-owned trust configuration. | (a)–(d) | (e), or an owner key compromise |
| Agent changes the policy | Policy pin (SHA-256 and validity) in the trust configuration. The policy is read from the trusted commit; a PR's policy judges nothing (doc 45). | (a)–(d) | (e) |
| Agent changes the verifier | Verifier identity is the hash of the deciding files; it must equal the record and a pinned hash. | (a)–(c). Detection only under (d): code changed in the clone is the code that runs the check. SIGN.3 should run a root-owned installed copy (§8). | (d) without SIGN.3, (e) |
| Agent replaces `allowed_signers` | There is no `allowed_signers` file. It is built in a temporary directory from the trust configuration only. A configuration inside the clone, not root-owned, a symlink or writable by group or others is refused. | (a)–(d) | (e) |
| Agent changes `origin/main` | No production mechanism relies only on `origin/main`: the policy and verifier pins live outside the clone. A ruleset without bypass protects `main`. | (a)–(d) | an owner merge of a bad change (human review), (e) |
| Agent changes the clock | The clock is read twice; a backwards step or a jump over 300 s blocks. Records cannot set the time. | (a), naive (d) | (d) with process-level time faking; (e) |
| Agent reuses a signature | The signature covers kind, scope, entry points, artifact and evidence. It is reusable only within scope and validity. Single-use is not offered (no trusted counter, §11). | (a)–(d) within its scope | reuse **inside** the signed scope and window, by design |
| Agent replaces the image | Image ID bound; inspected twice; manifest and config bound; `--pull=never` plus `--platform`; no tag fallback. | (a)–(d) | a compromised daemon (e) |
| PR changes the workflow that judges it | The judge comes from the base commit (doc 45 §9). A green check is never an approval. Signed authorizations are not read in CI. | (a)–(c) | (e) |
| Clone compromise | The trust configuration and pins are outside the clone. Under (d) the agent can still change the running code (row 3). | (a)–(c) | (d) partially, (e) |
| Docker daemon compromise | Not defended: the daemon runs what it wants. | none | (e) |
| Approval key compromise | Revocation (signer and authorization), signer validity window, rotation by a new entry. A hardware token is recommended (SIGN.3). | after detection | before detection |

**Not promised:** protection against a host administrator who can replace every trusted component (the
trust configuration, the verifier, `ssh-keygen`, the daemon or the clock).

## 3. Architecture

| Component | Location | Who may change it | Read by |
|---|---|---|---|
| Candidate code and candidate policy | working clone, PR branch | agent | CI static checks only; never trusted |
| Trusted policy | `refs/remotes/origin/main` (locally), PR base (CI) | owner merge (ruleset, no bypass) | `policy.load_trusted` |
| Trusted verifier | the deciding files' hash (`trust.verifier_sha256`), pinned in the trust configuration | owner, by changing the pin | SG4 |
| Trust configuration (signers, pins, revocations) | `/etc/pdr-security-gate/trust.json`, root-owned, not group- or world-writable, outside the clone. **Absent.** | owner, as root (SIGN.3) | `trust.load_production` |
| Signed records and signatures | authorization source (not configured) | anyone; integrity comes from the signature | SG5 `source` |
| Authorized public keys | inside the trust configuration only | owner | `trust.allowed_signers` (temporary) |
| Revocation state | trust configuration and trusted-policy `revocations` | owner | SG4, SG5 |

Separation of roles:
- **Producer** (agent): `authorization.candidate()` and `summary()`.
- **Signer** (owner): `ssh-keygen -Y sign`, outside the session.
- **Verifier**: `sg4_approval.verify` with `ssh-keygen -Y verify`.

None of the gate's files contains a signing call. A test enforces this (`test_agent_never_signs`).

## 4. Contracts and versions

| Item | Version |
|---|---|
| Implementation | 1.1.0 (was 1.0.0) |
| Stage result contract | `pdr.security-gate/1.0` (unchanged) |
| Policy | schema `pdr.security-gate-policy/1.0`, version 1.1.0 |
| Signed authorization | `pdr.signed-authorization/1.0` (new; it replaces the unsigned `pdr.execution-approval/1.0` record of R3, which was never issued) |
| Trust configuration | `pdr.security-gate-trust/1.0` (new) |
| Signature namespace | `pdr-security-gate-authorization@v1` |

**Additive policy evolution.** Four fields are added:
- `max_age_hours_at_execution`;
- `revocations`;
- `tool_authorizations`;
- `pull_authorizations`.

The CI judge is the base commit's 1.0.0 code, and it accepts this policy: this was checked with the base
validator. When the new code reads main's 1.0.0 policy, the absent fields grant nothing (test
`test_policy_1_0_0_is_read_restrictively`).

**Authorization kinds:** `build`, `execution`, `test`, `publication`.
- A build authorization never authorizes execution.
- An execution authorization never authorizes publication.
- `does_not_authorize` is fixed at `[budget, campaign, cloud, iam]`. Those kinds are refused outright
  (`kind_not_authorizable`). A security authorization never replaces a cloud, budget, IAM or campaign
  authorization.

**Fields.** Every field is required:

| Group | Fields |
|---|---|
| Identity | `contract`, `id` (`auth-` + 128 random bits), `kind`, `purpose` |
| Scope | `scope` (`entry_points`, `reusable`, `max_uses`) |
| Artifact | `artifact` (`image_id`, `index_digest`, `manifest_digest`, `config_digest`, `platform` {`os`, `architecture`, `variant`}, `components` {path: sha256}) |
| Evidence | `evidence` (`sbom_sha256`, `conventional_scan_sha256`, `compiled_scan_sha256`, `provenance_sha256`, `sg1_result_sha256`, `scanners`, `db` {`schema_version`, `built`, `source`}) |
| Policy and verifier | `policy` {`version`, `sha256`}, `verifier` {`sha256`} |
| Signer and time | `signer` {`principal`}, `issued_at`, `expires_at` |
| Limits | `namespace`, `does_not_authorize` |

## 5. Signed bytes

The signed bytes are the record's canonical JSON: sorted keys, `,` and `:` separators, ASCII only with
escapes, no whitespace, no trailing newline.

`authorization.parse` refuses:
- bytes that are not exactly their own canonical form;
- duplicate keys, floats, NaN or Infinity;
- non-ASCII content, or more than 64 KiB;
- unknown or missing fields at any level (unknown means critical: there are no ignorable extensions);
- values outside their pattern;
- unsorted or duplicate entry points;
- `expires_at` not after `issued_at`.

Timestamps have the single form `YYYY-MM-DDTHH:MM:SSZ`.

**Human summary.** `authorization.summary(bytes)` parses **the same bytes** that will be signed and prints
their SHA-256 first. The owner compares that hash with `sha256sum` of the file they sign.

## 6. Cryptographic verification

The verifier calls `ssh-keygen -Y verify` with:
- `-f <temporary allowed_signers>`, `-I <principal>`, `-n pdr-security-gate-authorization@v1`, `-s <signature>`;
- `-Overify-time=<gate clock>`;
- the record on stdin.

The environment is `PATH=/usr/bin:/bin`, a temporary `HOME`, and no `SSH_AUTH_SOCK`. No personal key,
agent or configuration is consulted.

The temporary `allowed_signers` carries for each signer:
- `namespaces="pdr-security-gate-authorization@v1"`;
- `valid-after` and `valid-before`;
- only non-revoked signers.

Accepted key types: Ed25519, ECDSA P-256 and P-384, and their FIDO (`sk-`) forms.

Only return code 0 counts as success. A malformed signature never reaches the tool. Any exception is
`internal_error` (fail closed). OpenSSH measured locally [M]: `OpenSSH_10.2p1`.

## 7. Time source (R5)

The root of temporal trust is the **host clock in UTC**. It is **not tamper-proof**.

What `clock.py` does:
- reads the clock at the start and the end of each verification;
- refuses a naive or non-UTC value, an unavailable clock (`internal_error`), a backwards step or a jump
  over 300 s (`clock_inconsistent`).

What the gate refuses:
- `issued_at` in the future of the gate clock;
- a DB built after issuance;
- a DB older than 24 h at issuance;
- a validity window longer than the policy's.

**Effective validity:**

> now < min(`expires_at`, DB built + 24 h, policy-pin `valid_until`, signer `valid_before`)

The binding bound is reported (`effective_bound`). With this rule, an authorization issued at the edge of
the DB window ends with the DB (≤ 24 h), never about 48 h later (test 15).

No external time query, no synchronization service, no change to the host clock. Tests use
`FixedClock`.

## 8. Trust origin and the human procedure for SIGN.3 (not executed)

The production configuration is absent: every signed check blocks with `trust_root_not_configured`, and
SG5 also blocks with `authorization_source_not_configured` and `manifest_unverifiable`.

The steps below are for the owner. They are documented only and were not executed.

1. **Generate the approval key** on a hardware token or a passphrase-protected file. It must be outside
   the agent's reach and distinct from the GitHub SSH keys.
   ```
   ssh-keygen -t ed25519-sk -C pdr-approval
   ```
2. **Write the trust configuration** as root:
   ```
   sudo install -d -o root -g root -m 0755 /etc/pdr-security-gate
   sudo install -o root -g root -m 0644 trust.json /etc/pdr-security-gate/trust.json
   ```
   Content:
   - `mode: "production"`, `enabled: true`;
   - one signer: principal, public key, validity window, `revoked: false`;
   - `policy_pins`: the SHA-256 of the merged policy, with an expiry;
   - `verifier_pins`: `verifier_sha256` of the merged code.
3. **Install a root-owned copy of the verifier** (recommended against class (d)) and run the guard from
   it. This needs a separate decision.
4. **Configure an authorization source and a manifest resolver.** Both are interfaces today: SG5 blocks
   while they are absent. This needs a separate implementation (SIGN.2) and decision.
5. **Enable approvals** with `approval.enabled: true` in the policy, through a reviewed and merged PR.
   This is a separate decision.

**Per authorization:**
1. The agent writes the `candidate()` bytes to a file plus the `summary()`.
2. The owner reviews purpose, kind, identity, platform, policy, evidence, validity and limits, and
   checks that `sha256sum` matches the summary's first line.
3. The owner signs outside the session:
   ```
   ssh-keygen -Y sign -f <key> -n pdr-security-gate-authorization@v1 record.json
   ```
4. The verifier validates the signature. The authorization is usable only for its kind, entry points,
   artifact and window.

One authorization per artifact, kind and scope: not one per command. Never a generic or permanent one.

## 9. Revocation, rotation, expiry and reuse

| Mechanism | How |
|---|---|
| Revoke a signer | `signers[].revoked: true` in the trust configuration (`signer_revoked`) |
| Revoke one authorization | its ID in `revoked_authorizations` (trust configuration) or in the policy's `revocations.authorizations` |
| Revoke an image | the policy's `revocations.images` or `blocked_images` |
| Policy change | the policy hash differs from the record or the pin (`policy_mismatch`, `policy_not_pinned`) |
| Verifier change | the verifier hash differs from the record or the pin (`verifier_divergent`) |
| Rotation | add the new key; set `valid_before` on the old one, or revoke it |
| Expiry | §7 |
| Reuse | allowed only within kind, entry points, artifact and window. `reusable: false` or `max_uses` gives `single_use_unsupported`: there is no trusted use-counter state or concurrency control, so single-use authorizations stay blocked. No remote store was created. |

## 10. OCI identity and platform (R2)

SG3 (doc 45 §4) remains the evaluator of the archive's digest chain. The authorization binds index,
manifest, config, platform and component hashes.

**SG5:**
- returns `ApprovedImage` (ID, platform, manifest, authorization ID);
- `platform_args` refuses a bare ID, so the daemon never chooses the platform;
- `run_argv` writes `--pull=never --platform <p>` and removes any other `--pull` or `--platform`;
- the resolver must confirm the manifest and config the daemon holds for that platform.

**No production resolver exists**, so SG5 blocks with `manifest_unverifiable`: the gate cannot yet show
which manifest the daemon would run. This is intentional, and it is listed for SIGN.2.

Callers updated: `execute.py`, `pipeline.py`, `reference_env.py`, `s02/cases.py`. The S-02 pinned diff is
now taken against the pre-gate commit `febfc42`.

## 11. Tool images (R3)

Inventory (policy `tool_authorizations`, every `actions` list empty):

| Tool | Reference | Role | Platform | Runs the analyzed artifact |
|---|---|---|---|---|
| Syft | `anchore/syft:v1.57.2@sha256:e97e20b6…` | sbom | linux/amd64 | no |
| Grype | `anchore/grype:v0.122.1@sha256:66158370…` | vulnerability-scan | linux/amd64 | no |

Action classes:
- **static inspection:** no container, needs no grant;
- **pull:** network;
- **tool-execution:** container without network;
- **db-update:** container with network;
- **artifact-execution:** never a tool action; it needs a signed execution authorization.

**`build_and_scan.py --skip-build`** now needs:
- `require_pull` for each upstream image (empty list: blocks);
- `require_tool_image(…, "pull")` for each tool;
- `"db-update"` for the Grype DB refresh;
- `"tool-execution"` for Syft and Grype.

Today the first call blocks. A tool that does not execute the analyzed artifact is not, for that reason,
authorized to execute itself.

## 12. Tests

New file `tests/test_security_gate_signing.py` (38 tests): the 30 scenarios of the brief, numbered as
there, plus 8 contract and trust units. `tests/sign_fixtures.py` provides the disposable keys:
- in an isolated `0700` temporary directory, with a temporary `HOME` and no `SSH_AUTH_SOCK`;
- principals in `*.invalid`, so the production loader refuses a test configuration;
- removed by test cleanup.

R3 tests adapted to the signed contract:
- `SG4Approval`;
- adversarial 01, 06, 08, 09, 14, 15, 16, 17;
- version assertions;
- fake gates in the harness and matrix tests now return an `ApprovedImage` and assert `--platform`;
- S-02 pinned-diff base.

Suite [M]: 1044 tests (+37 over 1007).

| Change | Tests |
|---|---|
| Signing tests (`test_security_gate_signing.py`) | +38 |
| `SG4Approval`: four tests replaced by three | −1 |
| **Net** | **+37** |

Result: 8 local skips and EEF-18 as the only expected failure.

## 13. Evidence (EEF)

`docs/evidence/a24a-sign1/`, produced by `tools/security/gate/evidence_sign.py` through `safe_publish`
(sanitizer, `MANIFEST.json`, `provenance.json`).

| Evidence class | Contents |
|---|---|
| `crypto-local` | disposable keys, deleted; no key or signature published |
| `static` | identities |
| `simulated` | SG5 with mocks, and a summary example |
| Real approvals | none |
| Functional | none |

`pdr.cec/1.0`, `eef/`, `dist/` and EEF Kit 1.0.0 are unchanged. No kit is published.

## 14. Multicloud portability

The core is reusable and cloud-free (stdlib Python plus OpenSSH ≥ 8.9 for `-Y verify` with
`verify-time`): `authorization.py`, `trust.py`, `clock.py`, `sg4_approval.py` and `sg5_preexec.py`.

| Kind | Components |
|---|---|
| GCP-specific | none in the gate |
| Provider-specific, outside the gate | callers |
| Host-specific | Docker CLI (SG5 inspect), containerd image store semantics (doc 45 §4), `/etc` location (Linux) |

Adopting the gate on AWS or Azure needs:
1. the same trust-configuration path or an equivalent protected path;
2. OpenSSH;
3. Docker or another OCI runtime resolver.

No Security Gate Kit is created in this stage.

## 15. Limits still present

**A24A-SIGN.2 (doc 48)** addresses the SG5 interfaces, the stage binding (R4), strict trust parsing, rollback
and the protected verifier package offline; contract 1.0 and trust 1.0 are superseded by 1.1. The limits below
are kept as recorded for SIGN.1; doc 48 §16 lists the current ones.

- **(d) and (e) classes:** the code that verifies runs from the clone (row 3 of §2). A root-owned
  installed verifier is a SIGN.3 decision.
- **SG5 interfaces not implemented:** there is no authorization source and no manifest resolver, so
  SG5 always blocks.
- **No single-use authorizations:** no trusted counter state exists.
- **Host clock trusted** (§7).
- **Daemon trusted.**
- **Signer authenticity rests on the owner's key custody:** hardware token recommended.
