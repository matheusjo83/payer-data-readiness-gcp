# 45. A-24a-R3: preventive security gate (offline implementation)

Status: implemented offline on `preventive-security-gate-offline` (A-24a-R3, 2026-12-14/15). The gate is
**not** remediation: it removes no vulnerability and approves nothing. **Approvals are disabled** in
the policy (`approval.enabled: false`), because the authenticity of an approval cannot be shown without
an additional mechanism (§6). Every blocked item of A-24a stays blocked (§10). Evidence classes: unit
and adversarial tests are **simulated** (synthetic fixtures and fakes); `reference_env.py verify
--static` against the local reference image is **static** [M]; no **functional** result is produced
here.

> **Update (A24A-SIGN.1, doc 46).** Merged as `f5a6575` (gate 1.0.0). SG4 now verifies only
> **SSH-signed** authorizations (`pdr.signed-authorization/1.0`); the unsigned `pdr.execution-approval/1.0`
> record of §6 was never issued and is replaced. SG5 binds platform and manifest; tool images need the
> trusted policy. Gate 1.1.0; approvals still disabled.

## 1. Architecture

Package `tools/security/gate/` (standard library only, no cloud SDK). Stages are named **SG0–SG5**
(security gate) rather than G0–G5, so they cannot be confused with the authorization gates `G-xx` of
docs/05-approvals.md.

| Stage | Module | Inputs | Blocks on |
|---|---|---|---|
| SG0 acquisition | `sg0_acquire.py` | acquisition-lock entry, the file already fetched (SG0 never downloads) | unknown type, origin not allowed, missing lock field, incomplete provenance, missing file, hash/size mismatch, blocked hash, DuckDB footer (platform, versions, magic) inconsistent, authenticity below the type minimum |
| SG1 pre-build inspection | `sg1_inspect.py` (reuses `tools/security/scan_compare.py`) | compiled-component inventory, conventional and compiled scans with their records, optional baseline, High triage, image policy | unidentified or partial relevant component, scan missing/incomplete/altered, scanner failure, DB invalid or older than the window at scan time, any Critical, any KEV, a High without triage, any exception in the image policy |
| SG2 controlled build | `sg2_build.py` | Dockerfile text, image name, trusted policy | unpinned base, `ADD <url>`, downloads, DuckDB INSTALL/LOAD, gated artifacts, `--network=host`, blocked hashes; and **no build authorization** in the trusted policy (empty today); `review` findings (package managers, hashed pip, indirect scripts, heredocs, ONBUILD) must be acknowledged one by one by the authorization |
| SG3 final image | `sg3_image.py` | `docker image save` archive (Docker or OCI layout), expected ID and embedded binary hashes | malformed archive, traversal/absolute/NUL/deep paths, devices (except the five of doc 76), FIFOs, dangling hard links, size/member/layer limits, blob not matching its digest, index/manifest disagreement, identity mismatch, diff_ids ≠ config, root user, platform mismatch, missing/changed/non-regular binary, blocked hash anywhere in the final view |
| SG4 verifiable approval | `sg4_approval.py` + `trusted.py` | record `pdr.execution-approval/1.0` read from the trusted commit | approvals disabled, untrusted origin, record absent at the trusted commit, record hash, other image, policy hash, stage hashes, DB age at approval, expired, owner decision absent from docs/05-approvals.md |
| SG5 pre-execution | `sg5_preexec.py` + `guard.py` | local reference, trusted policy, SG4 | implicit tag, blocked name/ID, image absent (no pull, no fallback), identity mismatch, SG4 not passed, ID changed or vanished during the check, internal error |

Every stage returns the contract structure (§2); an exception becomes `block / internal_error`
(`contract.fail_closed`); a malformed or contradictory result becomes `block`. Absence of findings is
never reported as coverage: coverage is a separate metric (§8). Execution limits: archive members,
layers, bytes, hashed file size, path depth and length (policy `limits`); git and docker inspections
have timeouts.

## 2. Contract and versions

| Item | Version | Where |
|---|---|---|
| Contract (stage result) | `pdr.security-gate/1.0` | `tools/security/gate/__init__.py` `CONTRACT` |
| Implementation | `1.0.0` | `IMPLEMENTATION_VERSION` |
| Policy | schema `pdr.security-gate-policy/1.0`, version `1.0.0` | `policy.json` (hash recorded in every result) |
| Approval record | `pdr.execution-approval/1.0` | `sg4_approval.SCHEMA` |
| Scan record | `pdr.scan-record/1.0` | `sg1_inspect.SCAN_SCHEMA` |
| Acquisition lock | `pdr.acquisition-lock/1.0` | `sg0_acquire.LOCK_SCHEMA` |
| Execution-path inventory | `pdr.exec-path-inventory/1.0`, version `1.0.0` | `exec_paths.json` |
| Adapter | GCP repository wrapper; no provider calls (the gate is provider-neutral) | this repository |

Result: `{contract, implementation, stage, subject, status: pass|block, inputs, reasons[{code,detail}],
evidence, evidence_class: simulated|static|functional, limits[], policy{version, sha256}}`.

**Multicloud reuse (documented, not adopted elsewhere).** Nothing in the gate names a cloud: the trust
root is a git commit, images are OCI archives, scanners are recorded by name, version and DB identity.
An AWS or Azure implementation would reuse the package unchanged and supply only its own policy file
and execution entry points. Not adopted in other repositories by this stage; `eef/` and `dist/` are
not modified; no new kit or release.

## 3. Security policy (`policy.json`)

Preserved, not relaxed: Critical blocks with **no exception** (`exceptions_allowed: false`; the
validator refuses any other value); KEV blocks; unidentified relevant components block; every new High
needs an entry in `tools/images/triage.json` (existing criterion); both scans (conventional and
compiled components) are mandatory. Blocked: the v1.5.6 extension binaries and gz files (ducklake,
postgres_scanner, httpfs), the DuckDB 2.0.1 alternatives, the A-24a candidate image ID, and the names
`generator`, `hapi-derived`, `hapiproject/hapi`, `a24a-candidate`. `build_authorizations: []`,
`host_load_approved: []`, `approval.enabled: false`.

**Vulnerability DB age.** The owner's preference, **24 h at the issuance of an approval**, is adopted
(`max_age_hours_at_approval: 24`; the validator refuses any window above 24 h). Feasibility [E]: Grype
publishes its v6 database daily (A-24a used one built 2026-12-14T06:33:18Z), so a 24 h window is met when
the scan that feeds an approval downloads the database the same day; it is not met by a cached
database of a previous day, which then blocks (stale DB is a block, not a warning). No other window is
needed now; none is proposed. An unavailable, invalid (`valid != true`) or identity-less database
blocks. Recorded for every scan: scanner name and version, DB schema version, build time, source, scan
time; and in the approval: approval time and the policy hash.

The gate never updates its own policy: the policy is read from the trusted commit (§6); a pull request
that edits `policy.json` is judged by the base policy, and the change is reported as "not in effect
until merged" (adversarial test 13).

## 4. Image identities (SG3)

| Identity | Binds | Used for |
|---|---|---|
| config digest | config, hence `rootfs.diff_ids` (uncompressed layers) | image ID with the classic image store |
| manifest digest | config + layer blobs (compression dependent) | recorded |
| index digest | per-platform manifests | image ID with the containerd image store (this host) [M] |
| registry digest (`RepoDigests`) | what a registry served | recorded only |
| file SHA-256 | one file of the final view | embedded binaries (SG0 locks) |
| platform | os/architecture/variant of the config | checked when given |

Finding [M]: on this host Docker uses the containerd image store, so `docker image inspect .Id` is the
**index** digest (`sha256:0174f3fa…` for the reference image), not the config digest. SG3 therefore walks
`index.json → image index → platform manifest → config → layers`, checks **every blob against its
digest**, refuses a disagreement between `manifest.json` and `index.json`, and records which address
the ID is (`id_kind`). Both kinds bind the layers. Only the image ID is used for execution decisions;
`docker run <ID> --pull=never` runs exactly that content.

Archive handling: streaming `tarfile` reads, nothing extracted to the host; whiteouts and opaque
directories replayed in memory (adversarial test 23); symlinks recorded, never followed; hard links
must point to an existing entry; traversal, absolute paths, NUL, devices and FIFOs refused (test 22; since doc 76, except five exact character devices).

## 5. Execution-path inventory (`exec_paths.json`)

| Path | Treatment |
|---|---|
| `tools/equivalence/execute.py` (harness containers) | **gated**: SG5, approved ID, `--pull=never` |
| `tools/equivalence/pipeline.py` (campaign: databases, steps, release) | **gated** |
| `tools/equivalence/reference_env.py` | **gated**: build → SG2; functional verify → SG5; extensions INSTALL → refused; `verify --static` runs no container |
| `tools/images/build_and_scan.py` | **gated**: each build → SG2; Syft/Grype only as the digest-pinned tool images of the policy, `--pull=never` at run |
| `tools/s01/client.py` (host DuckDB LOAD) | **gated**: extension files hashed before `import duckdb`; blocked or unapproved → refused (no host load approved) |
| `tools/s02/cases.py` (catalog container) | **gated** (SG5); the exact diff is pinned by tests/test_s02b.py |
| `tools/s02b/local_drill.py`, `tools/bench/c1_local.py`, `tools/bench/hapi_regression.py`, `tools/spikes/s01_*.py` | **blocked** at the start of `main()` |
| `tools/spikes/s02_slot_drill.sh`, `tools/requirements/lock.sh` | **blocked** before any command (`guard refuse`) |
| `runtime/pdr_step/shim.py` | constrained (stop/start/kill of mapped names only; reached through C1, blocked) |
| Dockerfiles, `reference.Dockerfile` | built only through the gated entry points; not modified |
| `.github/workflows/images.yml` | builds only in state `build_authorized` (§9) |
| `.github/workflows/ci.yml` | no container start; no DuckDB installed |
| opt-in tests (`PDR_EQ_INTEGRATION`, `PDR_EQ_PIPELINE`, `PDR_EQ_REFERENCE_PYTHON`, `PDR_S01_PYTHON`) | reach only gated paths; never set in CI |
| preserved branch `a24a-full-preserved` (supply_chain, extension_tests, integration workflow) | not on this branch; blocked |
| interactive host DuckDB, manual `docker` commands | **not covered** (§7) |

The tripwire (`tools/security/gate/exec_paths.py`, run by the `python` CI job and by
tests/test_security_gate_paths.py) fails on any tracked file, in any directory, whose content matches
the shared execution patterns and is not in the inventory, and on any gated/blocked file whose guard
call disappeared. A text search is a tripwire, **not proof of coverage**.

## 6. Authenticity and authorization model (SG4)

Producer and verifier are separate: `produce()` only binds hashes; `verify()` trusts nothing it did not
read from the **trusted commit** with `git show <commit>:<path>`: locally `refs/remotes/origin/main`,
in CI the pull request base. Consequences:

- a pull request cannot authorise itself by adding a record (the record is read from the base, test 14);
- a pull request cannot change the policy that judges it and use that change to approve itself (test 13);
- a record bound to another image, tampered, expired, or with a stale DB is refused (tests 6, 8, 9).

What each control gives, stated separately:

| Property | Given by | Status |
|---|---|---|
| accidental-tamper protection | record and stage hashes | yes |
| cryptographic integrity | SHA-256 chain from the record to the image ID and blobs | yes, for content; not for who wrote it |
| authenticity of the producer | — | **not shown**: a set of files and hashes is not proof of origin; the ruleset requires a PR and four checks but does not prove a human review |
| human authorization | owner decision row in docs/05-approvals.md, by reference | only as strong as the protected branch |
| local trust limits | whoever controls the clone can rewrite `refs/remotes/origin/main` | documented |

Because authenticity cannot be shown without an additional mechanism, **real authorization stays
blocked** (`approval.enabled: false`) and only the verification infrastructure exists (tested with an
injected trust root). No Sigstore, no `id-token`, no new keys or secrets.

**Future proposal (not implemented, needs an owner decision).** Option S1: the owner signs approval
records with an offline SSH or OpenPGP key kept outside the repository; the verifier checks the
signature against a public key pinned in the trusted commit (no CI secret, no id-token). Option S2:
GitHub-signed commits plus a required review by a second account, verified through the API (adds an
identity and an authenticated call). Option S3: Sigstore keyless with `id-token` (excluded by the
current rules). Recommendation: S1, as a separate ADR, when an approval is first needed.

## 7. Pre-execution check (SG5) and races

`guard.require_image(ref)` returns the approved **image ID**; callers run exactly that ID with
`--pull=never`, never the tag. Races: a tag moved after the check is irrelevant (the run uses the ID);
an image replaced under the same tag yields a new ID with no approval (test 1); an image removed between
check and run makes `docker run --pull=never` fail, with no fallback to another image or the default tag
(tests 12, 17); the ID is inspected twice within the check and must not change. Not covered: the host
owner can always run arbitrary `docker` commands or use DuckDB interactively; the mechanism controls the
project's entry points only. The daemon itself is trusted.

## 8. Metrics (`metrics.py`)

Reported separately: unique CVEs, component/CVE pairs, occurrences per artifact, inventoried,
relevant, identified and unidentified components, scanner coverage (identified relevant components
submitted / relevant components; "not proof of absence"), severity by source (scanner, CVSS sources,
vendor), KEV, new and removed, applicability unknown. The A-24a shape is reproduced on synthetic data:
**18 unique Critical, 18 pairs, 23 occurrences** (5 CVEs of one library compiled into two artifacts);
shared findings are never summed across levels.

## 9. CI (`images` states) and `verify --static`

`images.yml` runs `tools/security/gate/ci_images.py decide`; the decision code is taken from the base
commit when it carries the gate (bootstrap: this tree, restrict-only). Classification
(`tools/workflows/image_inputs.py`) is by path **and by content in any directory**; renames count as
two paths, so moving a security file anywhere still classifies (test 19).

| State | Check | Built? |
|---|---|---|
| `not_applicable` | success | no |
| `static_evaluation_completed` | success | no — summary: nothing built, scanned or approved |
| `static_evaluation_failed` | failure | no |
| `build_not_authorized` | failure | no (also: manual run, no merge commit, git error, internal error) |
| `build_blocked` | failure | no |
| `build_authorized` → `scan_incomplete` / `scan_failed` (scanner failure) / `scan_rejected` (Critical or KEV) / `artifact_not_approved` / `artifact_approved` | per state | yes, only here |

A green `images` check is never an image approval; `artifact_approved` additionally needs SG1 and a
verified SG4, impossible while approvals are disabled. The four required checks (python, terraform,
checkov, images) are unchanged; no ruleset change, no new required check. The `python` job runs the
gate tests (in `unittest discover`), the policy validation and the tripwire.

`reference_env.py verify --static [--image-archive saved.tar]` reads git objects, tree digests,
`docker image inspect` metadata and the saved image's `*.dist-info` names as data; it reports
`static: passed|incomplete|failed` and `functional: not executed|blocked`. [M] 2026-12-15 against
`pdreq-reference:v3.10.0`: static **passed** (upstream, suite, image: 68 distributions equal to the lock,
Python 3.12.16, linux/amd64, user 10001, id_kind containerd index; extensions: digests equal to the
record), functional **blocked** (the two extensions are blocked artifacts); `docker events` during the
run: none (the archive was produced before by `docker image save`, the only event). The functional
command is unchanged behind SG5 and was not executed.

## 9a. EEF-compatible evidence

`tools/security/gate/evidence.py` publishes `docs/evidence/a24a-r3/` through `tools/security/safe_publish.py`
(EvidenceSanitizer, kit scan, MANIFEST.json with bytes and SHA-256, provenance with source digests):
`gate-identity.json` and `reference-static-verify.json` are **static**; `simulated-stages.json`,
`metrics-simulated.json` (18/18/23) and `ci-states.json` are **simulated**; there is no **functional**
record. The `pdr.cec/1.0` contract and the kit are unchanged; A-24a diagnostic results are not promoted.

## 10. Blocks preserved and paths still not covered

Still blocked: candidate runtime, v1.5.6 extensions, the DuckDB 2.0.1 alternative, generator, HAPI,
equivalence opt-ins, `PDR_S01_PYTHON`, the manual integration workflow, the new dbt parser supply
chain, functional checkpoint integration, G-14, S-02B, S-03, bootstrap, WIF, C1. No DuckDB update; ADRs
unchanged; the GCS/gcsfuse path stays a hypothesis; no HMAC. Note: the A-23 equivalence campaigns used
the v1.5.6 ducklake and postgres_scanner extensions now listed as blocked; those results stay as
recorded, and any rerun is blocked by this gate.

Not covered: manual docker commands and interactive host DuckDB; the daemon and the local clone (trust
root); indirect execution not visible to the tripwire patterns; the bootstrap pull request is judged by
its own decision code (restrict-only). Paths that could not be wired are blocked (§5).
