# 55. A24A-SIGN.R: exact stage-record binding and layer verification (offline)

Status: implemented offline (2026-12-16) under the owner's SIGN.R brief. These changes are code, tests and
documentation only. Nothing was enabled or executed:
- approvals stay disabled;
- no trust root is installed;
- no workflow, credential or infrastructure changed;
- no image was built, pulled, scanned or run.

SIGN.3-GH and the remediations are not started.

## 1. Scope

The release plan row A24A-SIGN.R comes from the SIGN.2.1 review (doc 48 §18). It names three gaps and
nothing else:

| # | Gap (measured in the code at `63fec90`) | Result |
|---|---|---|
| R1 | `sg4_approval._stage_subject` checked the subject only for SG3 (identity, platform) and SG0 (component hash). SG1 and SG2 records were bound only by their hash, status and policy, so a passing SG1 or SG2 record of another artifact, scan or build was accepted | closed (§2) |
| R2 | `sg5_preexec._layers` returned `None` when the authorization bound zero or several SG3 records. The layer comparison with the image was then skipped, and only the manifest digest bound the image | closed (§3) |
| R3 | The threat model did not state the WSL interop root path | closed (doc 18 T-19, §4) |

## 2. R1: exact subject of the SG1 and SG2 records

**Subjects actually used** (read from `sg1_inspect.py` and `sg2_build.py`):

- **SG1** evaluates the compiled-component inventory and two scans.
  - The **compiled** scan target is always the canonical CycloneDX SBOM of the inventory
    (`compiled_sbom`).
  - The **conventional** scan target is a SHA-256 supplied by the caller. Two legitimate types exist: the
    SBOM file that the authorization signs (`sbom`), or the image config (`image_config`).
  - Each scan result has a result hash (canonical JSON of the scanner output).
  - Before this change, the SG1 result recorded none of these targets, result hashes or inventory hashes.
- **SG2** evaluates one Dockerfile (its SHA-256) for one image name, against the trusted policy's build
  authorizations. Before this change, the SG2 result recorded the Dockerfile hash but not the image name.
  The signed authorization did not name the build at all.

**Producer change**
- SG1 now records `evidence.subject` with three parts:
  - `artifacts_sha256`: the sorted unique SHA-256 of every inventory artifact, or `null` when any is
    missing or malformed;
  - the per-scan target, as `{type, sha256}`;
  - the per-scan `result_sha256`.
- The conventional target type is passed explicitly (`conventional_target_type`). An absent or unknown
  type is recorded as given; SG4 refuses it, and the SG1 verdict does not change.
- SG2 now records `evidence.image`.

**Contract change:** `pdr.signed-authorization/1.2` adds `artifact.build`: `null` for a prebuilt image, or
`{image, dockerfile_sha256}`. Records of 1.0 and 1.1 are refused, as 1.0 already was. Without this field,
no SG2 record could be bound to the authorized artifact. The only alternative was to accept any build the
trusted policy authorizes, which the brief excludes.

**SG4 rules** (`stage_subject_mismatch`, fail closed, no fallback)

| Stage | Bound to |
|---|---|
| SG0 | unchanged: a gated component hash, with coverage of every gated component |
| SG1 | `artifacts_sha256` equals exactly the set of `artifact.components` hashes. The compiled target is `{compiled_sbom, <the record's own compiled_sbom_sha256>}`. Each `result_sha256` equals the result hash of the corresponding signed scan file. Conventional target: type `sbom` → equal to the signed `sbom_sha256`; type `image_config` → `sha256:` + value equal to `artifact.config_digest`; any other type, missing field or extra field → refused |
| SG2 | `artifact.build` is present. The SG2 `image` and Dockerfile SHA-256 equal it, and `authorization` is `true`. The trusted policy contains exactly one matching build authorization, re-derived by the verifier. A build named while SG2 is declared not applicable → refused |
| SG3 | unchanged identity and platform, plus a well-formed ordered layer list (1 to `limits.max_layers` `sha256:` digests) |

## 3. R2: layer list with several SG3 records

- `sg5_preexec._layers` now returns one ordered list or raises `LayersUnverifiable`. SG5 reports this as
  `layers_unverifiable`, and the resolver is not called.
- Every SG3 record must carry the same non-empty ordered list of well-formed digests. Absent, malformed,
  empty, incomplete, reordered or divergent lists are refused, as is the absence of any SG3 record.
- The list is then always passed to `oci_identity.resolve`. When the inspect view is of the authorized
  platform, `resolve` compares the list with `RootFS.Layers`. Otherwise the layers are bound by the
  manifest digest (unchanged).
- No path skips the layer comparison any more.

## 4. R3: trust boundary in the threat model

Doc 18 gains actor A7 (any agent process on the shared WSL host) and two threats:

- **T-19: elevation through WSL interop.**
  - **Observed [M]:**
    - interop is enabled;
    - `/etc/wsl.conf` has no `[interop]` section;
    - `wsl.exe` is on the agent's `PATH`.
  - **Hypothesis [H], never executed:** the root path itself, and the reach into the owner's Windows
    session.
  - The local host is not a trust boundary. The intended boundary is GitHub-hosted ephemeral runners
    behind an environment approval, which is still subject to SIGN.3-GH validation.
  - D5 stays a residual risk, not accepted.
- **T-20: substituted stage records.** Controlled by §2 and §3.

## 5. Versions

| Item | Before | After | Why |
|---|---|---|---|
| Authorization contract | 1.1 | 1.2 | `artifact.build` (§2) |
| Gate implementation | 1.2.0 | 1.3.0 | changed SG1, SG2, SG4 and SG5 behaviour |
| Gate policy | 1.2.0 | 1.2.1 | only the declarative field `approval.contract` changed, from 1.1 to 1.2 |

The policy keeps every threshold and grant:
- approvals disabled;
- Critical and KEV block, with no exception;
- empty `build_authorizations`, `prebuilt_images`, `tool_grants` and `pull_authorizations`.

The policy content hash changes. As always, the pull request does not judge itself: CI reads the policy
from the base commit. The protected set (150 files) and the EEF kit are not touched.

## 6. Tests

- **New:** `tests/test_security_gate_signr.py`, 19 tests, many with sub-cases.
  - **R1:**
    - an SG1 record without a subject;
    - an SG1 record of another artifact;
    - a component set that is missing, a subset, a superset or malformed;
    - swapped, stale or absent scan result hashes;
    - every conventional-target type rule, including type confusion and extra fields;
    - the compiled-target rules;
    - cross-stage substitution;
    - the producer evidence of SG1 and SG2;
    - SG2 records for another Dockerfile or image, unauthorized, or in the SIGN.2 form;
    - an absent build;
    - a build not authorized, or authorized twice, by the trusted policy;
    - a build named while SG2 is declared not applicable;
    - 1.1 records and records with a missing or malformed build.
  - **R2:**
    - unit rules of `_layers`;
    - several consistent SG3 records compared with the image (equal passes, reordered fails);
    - several divergent, reordered or incomplete records refused before the resolver runs;
    - absent, empty, malformed or oversized layer lists refused by SG4.
- **Mutation check (local):** each fix was reverted in turn with `unittest.mock` (SG1 binding, SG2
  binding, `_layers`, the SG3 layer form). Each revert made its tests fail: 18, 9, 5 and 5 failing
  assertions, including sub-tests.
- **Existing tests:** the SIGN.2 fixtures now produce records with consistent subjects (`sign_fixtures`).
  The two version assertions were updated; no test was removed.
- **SIGN.2 evidence generator** (`evidence_sign.py`): it now produces contract 1.2 records. One run went
  to a scratch directory. Its 22 cases (12 crypto-local, 10 simulated) match the published
  `docs/evidence/a24a-sign2` in status and reason codes, with 0 differences. The published set was not
  rewritten.

## 7. Limits

- The verifier still runs as trusted code on an untrusted host until SIGN.3-GH. Nothing here makes the
  local host trustworthy (T-19).
- SG1 cannot prove that the inventory is complete. R1 binds the inventory that SG1 evaluated to the
  signed component set; it does not prove that no other component exists (doc 45).
- A producer still chooses the conventional target type. SG4 accepts only the two typed bindings and
  refuses everything else.
