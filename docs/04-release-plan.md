# 04. Release plan and backlog

Status: revised 2026-12-11 after the owner's approval brief. The version structure v0.1.0 →
v1.0.0 is kept. "Auth" names the gate in document 05 each item needs beyond the current
authorizations (A-02 G-00 local, A-03 v0.2.0 offline). Size: S (≤ ½ day), M (1–2 days), L (> 2
days) [E].

**Structural change (justified).** The brief requires offline evidence that shutdown and recovery
mechanisms are implemented and tested before the first authenticated campaign (§5), and authorizes
"security and control components that can be tested locally" in v0.2.0 (§14). The lease, the
cleanup core (plan/execute/verify) and the watchdog decision logic therefore move from v0.4.0 to
v0.2.0 (items 0.2-08..0.2-10); v0.4.0 keeps the campaign controller, evidence export and their
integration. The GCP parts of the spikes (brief §4) are added to v0.7.0 with their own gate, and
the minimal real cleanup validation (brief §5) precedes any experimental load.

## v0.1.0 — Discovery and foundation

| ID | Item | Acceptance | Auth | Status |
|---|---|---|---|---|
| 0.1-01 | Upstream analysis and baseline | doc 00, 02, `upstream.lock` | Q-01 | done (approved) |
| 0.1-02 | AWS analysis (read-only), reuse ledger | doc 00 §2–3, doc 17 | — | done |
| 0.1-03 | Architecture alternatives and proposal | doc 03 | Q-04 | done (conditionally approved) |
| 0.1-04 | ADRs 0001–0009 (+ 0010–0012 after decisions) | `docs/adr/` | Q-04 | done |
| 0.1-05 | Cost model, estimator, tests | `tools/cost` | Q-07 | done |
| 0.1-06 | Security, WIF, lifecycle, cleanup designs; no-organization revision; threat model | docs 07, 10, 11, 12, 18 | Q-03 | done |
| 0.1-07 | Equivalence method, test strategy, article method | docs 08, 09, 13 | — | done |
| 0.1-08 | Collaboration files, status, approvals register | AGENTS, CLAUDE, HANDOFF, WORK_LOG | — | done |
| 0.1-09 | Repository checks: JSON, links, identifiers/secrets, licence and provenance | `tools/checks/`, tests | — | done (G-00) |
| 0.1-10 | First local commit | checks green, ignored files reviewed | A-02 | done |
| 0.1-11 | Remote repository creation, push, branch protection, licence file | repo exists, `main` protected | **G-00 remainder**, Q-11 | blocked |

## v0.2.0 — Infrastructure as Code and control components (offline)

| ID | Item | Acceptance | Auth | Status |
|---|---|---|---|---|
| 0.2-01 | Pinned toolchain installer (Terraform, TFLint) with SHA-256 checksums into `.tools/` | `tools/terraform/install.sh`; mismatch aborts | — | done (offline, 2026-12-11) |
| 0.2-02 | Modules network, cloudsql, run-job, run-service, gcs-bucket, registry, secrets, workflows, watchdog, wif, iam, compute-vm; roots bootstrap, guardrails, campaign | `terraform fmt -check`, `validate` without backend, `terraform test` with mock providers | — | done (offline, 2026-12-11) |
| 0.2-03 | Profiles `c1-smoke`, `c2-benchmark`, `control-g-a` mapped to cost-model parameters | profile ↔ cost parameter test | — | done (offline, 2026-12-11) |
| 0.2-04 | IAM policy model `infra/iam/policy.json` + static checker + mutation tests + simulated negative permission tests | ≥ 1 mutation per guardrail detected; every negative case denied | — | done (offline, 2026-12-11) |
| 0.2-05 | Terraform security policy check (no keys, no public IP, no public members, explicit runtime SA, labels, region) | `tools/checks/check_terraform.py` + tests | — | done (offline, 2026-12-11) |
| 0.2-06 | WIF attribute condition and bindings generated from the policy model; offline claim-evaluation tests | positive and negative claim sets | — | done (offline, 2026-12-11) |
| 0.2-07 | FinOps revision: cumulative ledger, budget lines summing to 50, hour/day/30-day/duty-cycle/idle/forgotten/failure scenarios, credits reporting, cost categories | estimator tests | — | done (offline, 2026-12-11) |
| 0.2-08 | Lease on GCS generation preconditions (copied from AWS with provenance, `GCSStore`) | concurrency, renewal, expiry, release, abandoned recovery, races, stale holder | — | done (offline, 2026-12-11) |
| 0.2-09 | Cleanup plan/execute/verify on a fake inventory | idempotence, partial provisioning, interrupted campaign, ownership divergence, protected resources | — | done (offline, 2026-12-11) |
| 0.2-10 | Watchdog decision logic, dry-run default, hard age cap | false-positive and forged-registry tests | — | done (offline, 2026-12-11) |
| 0.2-11 | Sanitizer with GCP patterns (adapted from AWS) | every detected kind replaced | — | done (offline, 2026-12-11) |
| 0.2-12 | CI workflow (offline checks only) and infrastructure workflow **templates** outside `.github/workflows/` | workflow checker: no OIDC in CI, templates `workflow_dispatch` only, environments, actions by SHA | — | done (offline, 2026-12-11) |
| 0.2-13 | Licence, secrets and provenance checks in CI | `tools/checks/` | — | done (offline, 2026-12-11) |

v0.2.0 evidence: [docs/evidence/v0.2.0](evidence/v0.2.0/README.md); test inventory in doc 09 §3.
Changes made while implementing (each justified in the doc named): the WIF binding uses
`attribute.environment` with the workflow pairs in the provider condition (doc 12 §2); the lease
cannot be made undeletable on GCS (doc 10 §3, T-18); the watchdog cap defaults to 6 h (doc 11 §2,
Q-17); Cloud SQL modules carry a low-volume logging baseline (doc 09 §4).

v0.2.0 security and operations review (owner's second brief §2–§4, done offline 2026-12-11, A-04):

| ID | Item | Acceptance | Status |
|---|---|---|---|
| 0.2-14 | Lease deletion threat T-18: nine scenarios; fail-closed acquisition on an absent lease; no adoption of restored versions; intent hand-over | `tests/test_lease.py` `DeletionThreatTest`; doc 23 | done |
| 0.2-15 | Fencing support of GCP delete APIs; lease-store alternatives (GCS, Firestore, broker) | doc 23 §4–5, ADR 0013 (proposed) | done; G-08 run 2026-12-11 (doc 24 §10), recommendation in ADR 0013 for the owner |
| 0.2-16 | Cleanup review: unlabelled kinds, label drift, orphans, async-delete reconciliation, residual accounting | `tests/test_cleanup.py` | done |
| 0.2-17 | Watchdog review: cost priority under the per-batch bound, continuation batches, deleted lease judged from history | `tests/test_watchdog.py` | done |
| 0.2-18 | Q-17: evaluate a 5 h cap for C1; shutdown-timing model (scheduler interval and delay, failed invocation, async deletion, soft-delete residue) | doc 06 envelopes; recommendation: owner sets the guardrails cap to 5 h for the C1 period | done (analysis); decision at G-13 |
| 0.2-19 | Publication review for G-00 (history, ignored files, personal data, paths, identifiers, tokens, evidence, memory, other repositories) | doc 20 | done |

## v0.3.0 — Application and data adapters, offline parts of the spikes

| ID | Item | Acceptance | Auth |
|---|---|---|---|
| 0.3-01 | Fetch pinned upstream read-only; resolve image digests | lock completed | — · done offline: commit and annotated tag verified, digests resolved (upstream.lock) |
| 0.3-02 | **S-01 offline:** DuckLake data path (bearer token vs gcsfuse) against fake-gcs-server | decision record; HMAC only with Q-06 | — · partial offline (A-07): bearer-token request shapes probed against a local stand-in (DuckDB 1.5.6 + DuckLake write/read, every request Bearer); token-refresh finding; no real-GCS claim; decision waits for G-14; A-08: token-expiry probe (`s01_token_rotation.py`) and 15-point evaluation, real-validation plan (doc 19); **A-09: authenticated S-01 run against real Cloud Storage (22 cases, doc 28): object-store side done**; catalog side with S-02/S-03 |
| 0.3-03 | `pdr-step` and docker shim with a GCP backend (Cloud Run Admin API mocked) | upstream steps run unchanged locally | — · done offline (A-07): `runtime/pdr_step` (contract, exit codes 0/1/2/3, `results/<step>.json`), shim with local and Cloud Run backends (request shapes mocked; scaling mapping [H]), 16 tests; the C1 steps ran unchanged through it in the local benchmark (doc 06) |
| 0.3-04 | **S-02 offline:** Cloud SQL adaptations, non-superuser slot drill on PostgreSQL 16 + wal2json | drill passes with a non-superuser role | — · partial offline: slot create/peek/advance/drop as non-superuser passes; A-07 extension: allowlist, WAL cap loss, recovery, restart, delegation revoke (doc 19 S-02); upstream `cdc-check` with Cloud SQL adaptations still open; A-09: minimal authenticated plan (doc 29 §1, not authorized) |
| 0.3-05 | **S-03 offline:** API stack as a multi-container definition; failure-check adapter | local run of API checks | — · partial offline (A-07): API checks run locally in the benchmark; the 12 failure checks classified (5 portable, 4 need a Cloud SQL adapter, 3 not reproducible in one service; doc 19); separate-services variant not written; A-09: Cloud SQL adapter finished offline (post-condition read), A vs B compared (doc 29, recommendation A, needs an ADR) |
| 0.3-06 | Images (pipeline, api, legacy-db stand-in) with SBOM and scan | images CI green, offline | — · **done offline (A-09)**: runtime `pipeline` image without Java/Synthea (0 Critical), separate `generator` image (Synthea; 17 Critical, isolated, blocked), deduplicated inventory (32 Critical pairs, 20 ids), triage, image policy and gate, images CI workflow, per-image equivalence incl. Synthea dataset equivalence (doc 27); not published (G-12) |
| 0.3-07 | Workflows definition + local harness | steps, retries, exclusion simulated | — · done offline (A-07): intent ids, before/after reconciliation, no automatic re-run on ambiguity (19 harness tests, doc 10 §2.1); controller under the campaign lease (`pdr_lifecycle.controller`, 11 tests) |
| 0.3-08 | **Supply-chain debt SD-01 (Q-18):** hash-pinned Python requirements (PyYAML, Checkov and transitive dependencies), dependency review, reproducible install, vulnerability scan | `pip install --require-hashes` in CI; report in evidence | before G-07 or any authenticated workflow · done offline (SD-01 integrity; SD-02 advisories open) |
| 0.3-09 | **S-01 gcsfuse offline (Q-06):** semantics matrix (atomic rename, concurrent writers, consistency, cache, memory, recovery, operation costs) for DuckDB/DuckLake files; test plan for G-14 | doc 21; no equivalence claim | — · done offline (doc 21) |
| 0.3-10 | **S-04 offline (ADR 0013):** Firestore `Store` implementation behind the lease protocol, request shapes tested against a fake | same lease test suite passes on the Firestore fake | — · done offline (30 tests) |
| 0.3-11 | **Q-14 offline:** control-VM egress alternatives (pre-built images, Artifact Registry, Private Google Access, staging), costs, risks, comparability | doc 22; no real exception | — · done offline (doc 22) |
| 0.3-12 | **Q-12:** structured effort records (measured vs estimated) | `docs/collaboration/effort.md` + test of its format | — · done (tests/test_effort.py) |

## v0.4.0 — Lifecycle integration and evidence (offline)

**Released (A-13):** squash merge of PR #2 as `024d9ee` on `main`, tag `v0.4.0`, release
https://github.com/matheusjo83/payer-data-readiness-gcp/releases/tag/v0.4.0 (2026-12-13T00:39:27Z).

| ID | Item | Acceptance |
|---|---|---|
| 0.4-01 | Campaign controller (`campaign.py`) with registry, cost meter and TTL, using 0.2-08..10 | all failure rows of doc 10 §2 simulated | **done offline (A-10)**: `lifecycle/pdr_lifecycle/campaign.py` (preflight, lease, registry TTL, cost meter with measured override, wind-down never skipped, incident beyond the emergency margin); 13 tests `tests/test_campaign.py`, one per row plus TTL, busy and happy path |
| 0.4-02 | Inventory adapters per GCP service (API clients mocked) | request shapes tested; deletes send the assessed `etag` where the API accepts one (Cloud Run v2, Secret Manager) or `ifMetagenerationMatch` (GCS buckets) (doc 23 §4) | **done offline (A-10)** for 6 services (`lifecycle/pdr_lifecycle/adapters.py`): pagination, gaps recorded, services without an adapter make the inventory incomplete by construction, 409/412 = changed (not retried), 404 = done, long-running operations returned; 5 tests. Remaining audited services: later |
| 0.4-03 | Evidence export, outer package with upstream packages nested | sanitizer applied, SHA256SUMS | **done offline (A-09 §13)**: `tools/evidence/export.py` (sanitized text and `.gz` content, upstream nested unchanged, SHA256SUMS, deterministic archive; 3 tests). v0.3.0 export: 52 files; the 8 "project-number" replacements are Grype's 300 000 000 000 ns timeout (false positive), no identifier |
| 0.4-04 | Emergency procedure scripted and rehearsed in dry-run | doc 11 §4 | **done offline (A-10)**: `tools/emergency/emergency.py` (ordered owner commands, guards, never executes; `cleanup.yml` and the local CLI flagged as planned entry points); rehearsal `docs/evidence/v0.4.0-emergency-dry-run.json` (10 steps, 0 problems); 4 tests |

| 0.4-05 | S-02 authenticated (Cloud SQL PG16 logical decoding) | **operationally concluded, partial technical validation (A-12)**: 7 passed, 3 observed, 1 failed (C03), 2 not measured (C12, C13); cleanup verified; doc 33 §8.7 |
| 0.4-06 | Definitive reconciliation of G-08, S-01 and S-02 | **pending**: owner reading not before 2026-12-15T23:13Z and after the December 2026 billing period closes; never recorded as zero without evidence (doc 33 §9.1) |

## Post-S-02 backlog (A-12; none of it authorized)

| ID | Item | Auth |
|---|---|---|
| S-02B | Complementary Cloud SQL campaign: least-privilege users, `cloudsqlsuperuser`/CREATEROLE, revocation time, slot removal, WAL growth protection; own estimate (envelope proposal USD 0.50) and acceptance (doc 33 §8.9). **Offline preparation done in A-17** (doc 36: C03/C12/C13 design and code in `tools/s02b/`, local drill [L], collection matrix, estimate worst case USD 0.24 [E], runbook); authenticated run not started | owner decision (G-14) |
| PG-WAL-01 | WAL retention guardrail and watchdog check: measured 4.05 GiB/h for the C10 loop [M], disk extrapolation [H]; `max_slot_wal_keep_size` minimum 100 GiB is no cap on 10 GiB; report-only slot check (doc 33 §8.8). **Offline guard implemented in A-17** (`tools/s02b/wal_guard.py`, observe/simulate only; thresholds 50/65/80% disk, 1/2 GiB inactive slot, 90/45/20 min measured time to the cleanup line; doc 36 §4) | design offline done; action under G-11 |
| EEF-00 | Experimental Evidence Framework (multicloud), **offline implementation done in A-14** (PR #3, squash `3db0f9a`) **and reviewed in A-15** (PR #4, squash `622cbbc`); **ADR 0015 Accepted** (A-16.1), doc 34. **Prerequisite of every future authenticated campaign** (S-02B, PG-WAL-01, S-03, C1): each must emit a `pdr.cec/1.0` document and pass the conformance suite. Gates unchanged. Subitems below | owner review of the PR |

### EEF-00 subitems (A-14)

| ID | Item | Depends on | Acceptance | State |
|---|---|---|---|---|
| EEF-01 | Common Evidence Contract v1 (`pdr.cec/1.0`), conventions, compatibility rules, field dictionary, platform extension schemas | — | schema validated by the bundled validator; dictionary generated and checked; missing never zero; 11 statuses | done offline |
| EEF-02 | Core: validator, contract rules, checkpoint runner (timeout, bounded retries, cleanup reserve), assembler | EEF-01 | collection never delays cleanup (tests); failures recorded, partial never complete | done offline |
| EEF-03 | Sanitization and export-format safety (HTML/SVG/MD/CSV/PNG/PDF/gzip/tar) | EEF-02 | neutral rules + provider packs; format findings block publication; tests with synthetic values only | done offline |
| EEF-04 | Manifest (roles, origins, transformations, SHA-256, sanitization status) | EEF-02, EEF-03 | deterministic content digest; verify detects drift; integrity ≠ authenticity stated | done offline |
| EEF-05 | Reports (HTML, MD, JSON, CSV), SVG charts and diagrams | EEF-02 | 12 sections; unavailable data marked; deterministic bytes; no active content | done offline (PNG/PDF deferred) |
| EEF-06 | Finance mapping (ledger, manual billing CSV) | EEF-01 | pending stays pending; provisional readings never billed; FX with source and level | done offline |
| EEF-07 | GCP provider: 17 collector catalogue, offline adapters, pattern pack, style | EEF-02..05 | live mode refused; read-only permissions; [P]/[E] costs; fixtures synthetic | done offline |
| EEF-08 | Retrospective reports G-08, S-01, S-02 | EEF-05..07 | originals untouched (digest test); outcomes not reclassified; costs pending | done offline |
| EEF-09 | Conformance suite K1–K9, provider template, AWS/Azure adoption guide and minimal fixtures, transfer kit 1.0.0 with licence and governance | EEF-01..05 | kit rebuilds byte-identical; runs isolated from the extracted kit (3.12–3.14); GCP provider excluded; K9 detects edited or added shared files | done offline (A-15) |
| EEF-10 | images workflow conclusive on every PR; ruleset recommendation | — | docs-only PRs get a successful `images` check; ruleset changed only by the owner | done offline (ruleset: owner) |
| EEF-11 | Live collectors for a named campaign (API enablement and read-only grants per doc 34 §4) | EEF-07, campaign gate | inside the campaign window and reserve; [P] costs checked first | **not authorized** |
| EEF-12 | PNG/PDF output, official provider icons | EEF-05 | dependency or licence review approved | not started |
| EEF-13 | PG-WAL-01 metrics through the contract (`wal.retained`, growth rate, slot metrics with workload context) | EEF-02, PG-WAL-01 design | no extrapolation stored as observed | implemented offline in A-17 (`tools/s02b/evidence.py`: `wal.retained`, `wal.retained_growth`, `wal.minutes_to_cleanup_line` as hypothesis; simulated fixture passes K1–K9); live collection with S-02B |
| EEF-14 | Engineering-process extension populated from a human-written decision record | EEF-02 | no invented times; attribution limits stated | optional, not started |
| EEF-15 | Publish kit 1.0.0 as its own release line (`eef-kit-v1.0.0`; tar, `.sha256`, `KIT-MANIFEST.json`), separate from application tags; v0.4.0 stays Latest | EEF-09, ADR 0015 Accepted | tag on the `main` commit after the A-16.1 documentation PR; `package.py --check` and tar SHA-256 `70718580dc69b2d28c3659f6094426a7eb27850d141d4e6fcf8534206805e7ad` (A-15 value) re-verified; conformance K1–K9 from the final tar; assets re-downloaded and re-verified | **authorized (A-16.1)**; done after this documentation PR merges; the release page is the record |
| EEF-16 | Adoption in payer-data-readiness-aws (EEF work already in progress there, independently: reconcile it with the published kit, no duplicate core) and later -azure (starts only after the GCP or AWS implementation is complete) | EEF-15 | those repositories vendor the same published tar, keep `eef.lock`, pass K1–K9 in CI; handoff in doc 35; this repository changes nothing there | AWS: in progress outside this repository; Azure: not started |
| EEF-17 | Owner decision on INC-2026-12-13-01/-02 in the published originals (optional redaction of the current tree with provenance; history cannot be cleaned); optional repository sanitizer rule for random resource ids and caller IPs in future evidence | — | DuckLake synthetic file names allowlisted; no history rewrite; measurements intact | **owner decision (A-18): option A**, sanitization of the current public tree with a provenance record (doc 37 §2); no history rewrite, tags and releases unchanged; **current-tree remediation done** (A-19, PR #7 squash-merged as `94ffa0b`, accepted in A-19.1): five files redacted, `SANITIZATION.json` records, retro outputs regenerated, adapter 1.0.1 (doc 37 §4). History, tags, release source archives and the PR #7 diff still hold the values (not removable; no rewrite authorized). The recurrence-prevention rule is no longer optional: see EEF-20 |
| EEF-18 | Kit 1.0.1 (PATCH) candidate: the IPv6 rule matches Python slices such as `[::2]` (false positive found in A-16.1); keep bracketed URL hosts detected | EEF-15 | test with code slices and real addresses; new version, never a replacement of 1.0.0 | regression case added in A-17 (`tests/test_eef18_regression.py`, expected failure against 1.0.0; doc 37 §3); kit unchanged, no 1.0.1 |
| EEF-19 | Authenticated collectors for S-02B (save raw M03, M08, M10, M12 responses before cleanup and feed `tools/s02b/evidence.py`; doc 36 §6) | EEF-13, matrix approval | redaction before write; never raw audit entries; costs never zero | **implemented offline (A-20)**: collectors M01–M14, bounded client, guard inputs, identity spec, simulated campaign (doc 38); live use needs G-14 |
| A201-F1..F3 | A-20.1 review findings: post-generation EEF-20 check of report files; runner cancellation wired to the API client (or process isolation for live collectors); post-cleanup reads mapped to the owner; plus the PG-WAL-01 stop-confirmation check | EEF-19, EEF-20 | tests for each; no kit change | **implemented offline (A-21)**: `tools/security/safe_publish.py`, `tools/s02b/isolation.py`, `tools/s02b/post_cleanup.py`, `tools/s02b/stop_confirm.py`; 49 tests; doc 39 §2–§5 |
| PRE-G14 | Pre-G-14 operational review: definitive S-02B runbook, permissions and APIs, M09, PG-WAL-01 budget and stop, financial limits, watcher, sanitization, evidence, cleanup and audit, success/interruption/inconclusive criteria; decision list (doc 38 §10.6) | A201-F1..F3 | owner decisions recorded | **review prepared (A-21)**: doc 39 (runbook §8, identities §7, FinOps §9, effort §10) and doc 40 (G-14 proposal); owner decisions pending; G-14 not authorized |
| G-14 | Authenticated S-02B campaign | PRE-G14, cost reconciliation after 2026-12-15T23:13Z (or waiver), owner decisions (doc 40 §20, incl. the watcher decision) | doc 40 | **not authorized** |
| WATCHER-WS | Watcher depends on the owner's workstation (suspension, reboot, power loss, crash not covered) | — | owner decision before G-14 (doc 39 §12.6) | **open** |
| A21-1-INT | Integrate the A-21.1 adjustments (`bdc49b5`) missed by the PR #9 squash | — | cherry-pick, identical tree; tests 798 | **done**: PR #10 squash-merged as `89d69d9` (A-21.3) |
| OFFLINE-WAIT | Offline activities while waiting: 0.5-01 harness, 0.5-02 matrix, generator image rebuild options, HAPI re-scan, kit 1.1.0 paper (doc 39 §12.10) | — | each needs its own brief | 0.5-01 **authorized and implemented offline (A-22, doc 41)**; 0.5-02 **authorized and implemented offline (A-23, doc 42)**; generator rebuild options, HAPI vulnerabilities: not authorized |
| A24A-EXT | DuckDB extensions packaged in the pipeline image (ADR 0016 proposed; preserved on `a24a-full-preserved`) | official signed build whose compiled components pass the gate | zero Critical in image and compiled-component scans; no exception | **blocked** by the gate (A-24a-R1; doc 43) |
| A24A-DEV | Process deviation of A-24a: candidate run before the gate concluded | — | recorded, results diagnostic only | **recorded** (doc 43 §3); corrective action = A24A-R3 |
| A24A-CKP | CDC checkpoint comparator in the functional campaign (B-CDC-CHECKPOINT) | A24A-EXT or a cleared image | two rounds, checkpoint case evaluated, not only simulated | comparator **integrated offline** (A-24a-R2); campaign wiring **blocked** |
| A24A-SCAN | Complementary scan analysis of compiled components | — | artifacts only, no suppression, gate unchanged | **done offline** (A-24a-R2, `tools/security/scan_compare.py`) |
| A24A-R3 | Preventive pre-execution gate for pipeline, generator and HAPI (acquisition, controlled build, final evaluation, execution approval, adversarial tests) | owner brief | doc 44 §1, doc 45 | **implemented offline** (A-24a-R3; SG0–SG5, 24 adversarial tests); approvals disabled until a signing mechanism is decided (A24A-SIGN) |
| A24A-SIGN | Authenticity of execution approvals: SSH-signed authorizations under human control, trust configuration outside the clone (doc 46) | owner decision | SIGN.1 verifier, contract, R1–R6 and tests offline; SIGN.2 authorization source and manifest resolver; SIGN.3 owner key, root-owned trust configuration, then a separate enablement decision | **SIGN.1 implemented offline and merged** (`00a0fde`; approvals disabled); SIGN.2/SIGN.3 not authorized |
| A24A-SIGN.2 | Authorization source and manifest resolver (proposal outside the repository), with the mandatory blockers from SIGN.1.1: B1 rebind the SG0/SG2/SG3 verdicts (regression R4 versus the R3 SG4), B2 strict trust-configuration parsing, B3 rollback protection, B4 `manifest_unverifiable` mandatory until the resolver exists, B5 S-02 test independent of git history | owner brief | B1–B5 tested before any enablement | **B5 closed** (A24A-SIGN.1.3: PR #16 merged as `36905c1`, `ci` green on `main`); B1–B4 and A–H **implemented offline and tested with fixtures** (A24A-SIGN.2, doc 48, draft PR); not validated operationally; SG5 blocks until SIGN.3, whose precondition is the owner's operational-boundary decision (doc 48 §2.4) |
| A24A-SIGN.R | Mandatory before any real enablement (from the SIGN.2.1 review): re-check the subject of the SG1 and SG2 records (today bound by hash and status only); verifiable layer handling when an authorization carries more than one SG3 record (today the layer check is skipped and only the manifest digest binds); state the WSL interop root path in the threat model | owner brief | adversarial tests for both | **done offline and merged (2026-12-16, doc 55; PR #27 → `8cab049`)**: SG1 and SG2 records bound to their exact subject (contract 1.2 adds `artifact.build`), one consistent SG3 layer list or refusal, threat model T-19/T-20; SIGN.3-GH next |
| A24A-HIST | Independent classification of the 132 historical EEF-scan findings (identical to `main`; reviewed as public third-party data and metadata, no owner identifier, no active credential; resource UUIDs of S-01, 12-digit values and IP addresses still to classify) | owner brief | — | each class justified; no suppression without a record | **done offline** (doc 53, draft PR): 132 reproduced at `00a0fde` and `7e63209` (set SHA-256 `73a7656d…`); 0 confirmed exposure, 46 proven false positives, 86 non-sensitive identifiers, 0 inconclusive; all from v0.1.0–v0.4.0 evidence; **merged** as `3f9611c` (PR #22); approved as the classified historical baseline without automatic exceptions; 131 was an earlier category sum, one resource uuid short (doc 53 §2) |
| EEF-PREC | Scanner precision observations from A24A-HIST (doc 53 §5): four-part versions read as IPv4, CPE strings read as password assignments, a Grype timeout read as a project number; for the provider-neutral EEF Core | owner decision (A24A-HIST merge); EEF owner decision before any change | no pattern change without its own brief and tests; no allow-list | **backlog (not implemented)** |
| BOUNDARY-GH | Trust boundary on GitHub-hosted ephemeral runners (doc 54): agent identity, enforced human approval, gated build, scan and regression in CI, owner-performed merges | owner decision (2026-12-16); each step needs a brief | no claim of local isolation; zero Critical and zero KEV and full equivalence kept | **direction approved; step 1 (records) done; agent identity and enforced human approval in place (A1, 2026-12-16, doc 54 §4)**; next: SIGN.R, then SIGN.3-GH (each with its own brief) |
| GATE-PIN | **Pin the modules that produce evidence in the chain of trust**: the thirteen modules of doc 77 §3 (SG0 to SG3, pipeline, run driver, guard and helpers), today bound only by the run's commit | owner brief; new verifier version and anchor sequence | a change in any of them is refused by the anchor check; adversarial tests; no existing pin bypassed | **done offline** (doc 80): PR #62 merged as `3de9c7d`; operational evidence pending, planned in doc 81 §9 |
| CI-CRYPTO | **Mandatory cryptographic tests in CI**: the 4 tests of `tests/test_image_signature.py` that CI skips today, because `cryptography` is not installed (doc 74 §6) | owner brief; workflow change with a dependency pinned by hash | the 4 tests run in CI, and CI fails if any is skipped | **done** (doc 79): PR #61 merged as `421bfb7` |
| V2.5 | Earlier approvals, listed or omitted by the GitHub API (doc 79 §2); prospective, does not replace V2.3 | next authorized run with a re-run; no dedicated dispatch | operational evidence only; offline tests never make it pass | **pending** |
| R1-PREP | **Preparation of R1** (doc 81): ten problems of the recipe, base with Python 3.12, OpenSSL series, complete inventory, criterion V3.7, order of the next PRs | owner brief; decisions D1 to D5 of doc 81 §11 | each problem solved, or refused by the owner, before any window | **analysis merged** (PR #63, `5a5dbf9`); D1 to D3 approved with conditions; inventory merged (doc 82, PR #64, `419c9d7`); D5 to D7 approved with conditions; options for DuckDB in doc 83 and alert in doc 84 (PR #65, `96dd66d`); D8 approved as direction only, ADR 0020 accepted in concept and not in force (D9); work independent of the next baseline in doc 85 (PR #66, `882d61c`); refusal list and temporary area (doc 86, PR #67); SG3 user and volumes, isolation review and probe criteria (docs 87 to 89, PR #68); container output, swap, exact command and layer lists implemented offline (doc 90, PR #69, `98005bc`); probe version 2 (doc 91, PR #70, `f2cef71`); run window C (doc 92, PR #71, `66df435`); campaign stopped at IS.7, window closed (doc 93, PR #72, `05962c3`); N11 corrected offline, probe version 3 (doc 94, PR #73, `2d5066a`); run window D (doc 95, PR #74, `070a449`): **GP.1 to GP.4, IS.1 to IS.11 and V2.5 passed**, window closed (doc 96, PR #75, `e431cd4`); **N3 and N10 implemented offline, verifier 1.15.0** (doc 97, PR #76, `33b8dbc`); **N12, health check disabled and variable values hidden, implemented offline, verifier 1.16.0** (doc 98, PR #77, `d21476f`); **probe version 4** offline, PR #78, `cf10720` (doc 99); **policy 1.5.9** authorizes its recipe, anchor 21 (doc 100, PR #79, `eb3c6e1`); the recipe is in its place (doc 101, PR #80, `f5a6142`); run window E (doc 102, PR #81, `71ddf7f`): **GP.1 to GP.4, IS.1 to IS.11, HC.1, HC.2, EV.1 and EV.2 passed**, closing with policy 1.5.11, anchor 23 (doc 103, draft PR); one consolidated revalidation planned before R1, one run and two approvals; attempt number in the evidence's name (doc 92 §5) pending; recipe not changed; **R1 suspended: CVE-2026-111497 in DuckDB 1.5.6** |
| RESUME-1 | **Consolidation of the resumption analysis** (doc 104): state, six P0 gaps, critical path, completion criteria | owner brief (2026-12-30) | documents consistent; offline checks green | **done**: PR #83 merged as `2684cdd` |
| GATE-INV | **Gate: inventory bound to the bytes and coverage evidence per component** (doc 104 §2, L01 and L02), with a sanitized list of findings also when SG1 passes | owner's review and merge of RESUME-1 | the false negative of doc 104 §1 is refused; omitted, renamed, embedded and inconsistent components refused; no scanner data is a refusal; earlier controls kept; CI duration compared with doc 104 §9 | **done offline** (doc 105): PR #84 merged as `03df66c`; verifier 1.17.0, anchor 24; no real run yet |
| CI-PAR | **CI in less time, with every test** (doc 106): unit tests in parallel, Terraform mutations in parallel after a passing baseline | owner brief (2026-12-30); the owner applies one line of `ci.yml` | same tests and required checks; every test accounted for; before and after compared with enough runs | **done**: PR #85 merged as `1b23f71`; critical path from 184 s to 68 s (medians) |
| TF-ACCOUNTED | **Every required Terraform test accounted for** (doc 106 §8) | owner brief (2026-12-31) | a missing, skipped or unfinished test fails the CI, shown in the real CI | **done**: PR #90 merged as `789dbdc` |
| BENCH-1 | **Lost reply to a COMMIT** (doc 107, L06): rules, local bench on a model, protection of the files of confirmed writes | owner brief (2026-12-30) | the seven criteria of doc 107 §6; L06 stays open until the real engine and the cloud pass the same cases | **done** (rules and model): PR #86 merged as `8bcaacb`; **L06 open** |
| BENCH-1a | **Open:** `run_statement` calls a second lost reply a failure (doc 107 §4) | with the image work, PR 8 | the test that records the defect is inverted | not authorized |
| BENCH-1b | **Open:** `gs://` adapter for the rules of doc 107 | owner brief | same cases, with the paths and errors of Cloud Storage | not authorized |
| BENCH-1c | **Open:** protection of the lakehouse objects (ADR 0021): least right to delete and recoverable objects | analysis of compatibility and costs | the questions of ADR 0021 answered before S-01B | direction accepted; no change authorized |
| BENCH-1d | **Open:** the cases of doc 107 with a real DuckLake | authorization for the engine | the bench passes with DuckDB, DuckLake and PostgreSQL | not authorized |
| S02B-PREP | **S-02B prepared offline** (doc 108): time, watcher, stop rules, cleanup, prices | owner brief (2026-12-30) | scripts and rules tested offline; prices read again; what is missing for G-14 is listed | **done**: PR #87 merged as `a0abf2f`; G-14 not authorized |
| S02B-DEC | **Decisions on S-02B** (doc 108): C12, stopper in detail, Auth Proxy 2.28.4 | owner brief (2026-12-30) | stopper specified and checked offline, not deployed; digest equal to the official one; program not run | **done**: PR #88 merged as `c17ac73` |
| S02B-DRIVER | **The driver of S-02B** (doc 110), offline: order, stop rules, C03, C13, C12, cleanup, rehearsals | owner brief (2026-12-31) | no DuckDB, DuckLake or container; limits applied by the code; simulated and operational evidence kept apart | **done**: PR #91 merged as `b500ad3` |
| S02B-LIVE | **Open, mandatory before the campaign:** the live adapter of the driver (APIs, database, proxy), with the collectors M01 to M14 | doc 110 §1 | own pull request and review; refused by the code until G-14 | not authorized |
| S02B-RESIDUAL | **Open, risk:** workstation lost and both jobs of the stopper failing leave the instance alive (doc 111 §5) | owner | accepted or reduced before G-14 | owner decision |
| PAUSE | **Pause of the GCP work** (doc 111): state, progress by nature, open items, order of the resumption | owner brief (2026-12-31) | documentation only | **this PR** (draft) |
| GATE-P0-LIB | **P0, open:** a library inside a listed file is found only by the short texts of a table (doc 105 §5) | owner brief | decided method for what the table does not know; negative tests | not authorized |
| GATE-P0-VER | **P0, open:** no accepted proof of the version of a copy that shows none, such as Brotli (doc 105 §4) | owner brief; gate change | version proved from the verified source and bound to the build | not authorized |
| GATE-P0-COV | **P0, open:** products without a recorded answer of the scanner (cpp-httplib, ICU and others); three answers seen only with Grype 0.124.0 (doc 105 §2 and §4) | owner brief | each relevant product has a shown source of data, with the pinned scanner | not authorized |
| GATE-P0-PY | **P0, open:** machine code of the official Python image, outside the system packages, unknown to the gate (doc 105 §4) | owner brief; choice of base | every such file identified, or a base where Python is a system package | not authorized |
| A24A-SIGN.3 | Owner setup: approval key (hardware token recommended), `/etc/pdr-security-gate/trust.json` (root-owned), optional root-owned verifier copy (doc 46 §8) | owner action | done outside the agent session | proposed, not authorized; **redefined 2026-12-16** (doc 54): no local trust-root installation; becomes the GitHub-side setup of BOUNDARY-GH; **SIGN.3-GH implemented offline** (doc 56): run-bound owner signature, trust anchor on `main` with rollback check, inactive `candidate.yml` template; key (D6), anchor, activation and enablement pending owner decisions |
| A-24b | Static remediation plan for the Synthea generator (17 historical Critical, jar inventory, fixed releases, dataset regression) | owner brief | phase 1 static; phase 2 after A24A-SIGN | **phase 1 done offline and merged** (doc 49, PR #18 → `bca92e1`): 17 historical Critical reconciled (5 advisories, 10 components); FreeMarker 2.3.31 Critical found statically (scanner blind spot); no official fixed release; recommendation C (reproducible rebuild of the v4.0.0 tag with commons-text 1.10.0, FreeMarker 2.3.35, HAPI ≥ 8.10.3); phase 2 not authorized; running a candidate is blocked until SIGN.3 |
| A-25 | Static remediation plan for the standalone HAPI FHIR Server (historical Critical per artifact, the two Spring MVC findings, inventory coverage, official alternatives, compatibility, regression matrix) | owner brief | phase 1 static; phase 2 after an owner decision on the HAPI 9 line (ADR) and SIGN.3 | **phase 1 done offline and merged** (doc 50, PR #19 → `80ab9f4`; HAPI 9 recorded as candidate only in ADR 0017): rc2's 2 Spring Criticals have no OSS 6.2 fix; JRE 21.0.12.1 is invisible to the scanner and in range of two OpenJDK issues rated 9.1 by the vendor; v8 line blocked; recommendation: owner decision on F (HAPI 9), then D2 (reproducible rebuild of starter `f92bae72` with Tomcat ≥ 11.0.25, no OTel agent, fixed JRE); phase 2 not authorized |
| A-26 | Complementary static remediation plan for the DuckDB extensions (libpq and CRoaring identity, official build process, vendor fixes, signing and trust, compatibility, three-family consolidation) | owner brief | phase 1 static; phase 2 after SIGN.3 and an owner decision on the self-built package | **phase 1 done offline and merged** (doc 51, PR #20 → `067ce0d`; HAPI 9 ADR 0017, DuckDB alternative D formalized as ADR 0018 candidate in A-27); remediation not implemented |
| A-27 | Static compatibility study of Synthea (HAPI library APIs, FHIR core alone versus a HAPI move, commons-text, FreeMarker, GraalVM, unknown components, generator JRE patch evidence, regression plan) | owner brief | phase 1 static; phase 2 after SIGN.3 and an owner decision on the candidate | **phase 1 done offline** (doc 52, draft PR): FHIR core alone not viable; candidate HAPI 8.10.x (core 6.9.12) with commons-text 1.10.0, FreeMarker 2.3.35 and one Flexporter import change; contingency HAPI 8.12.1; JRE: 49 applicable CVEs documented fixed in the installed Debian build; **merged** as `7e63209` (PR #21); decisions approved conceptually (doc 05 row A-27 merge) |
| A-27-REM | Mandatory activities of the Synthea and generator remediation, no exceptions: decide the 22 High pairs outside the HAPI line (jackson-databind, jackson-core, commons-compress, xstream, beanutils, commons-io, guava, json-smart, snakeyaml 2.0, ucum); establish the identity of SimulationCoreLibrary, the GraalVM shadowed libraries, libtruffleattach and ICU4J 69; update the OpenJDK advisory mapping after 2026-11-17 | owner decision (A-27 merge); part of the Synthea remediation, after SIGN.3 | each item closed with evidence; zero Critical and zero KEV kept | **pending** |
| A24A-GCS | GCS data path without the blocked httpfs (S3 gcsfuse, profiles, later official DuckDB) | owner brief, doc 21 spike | doc 44 §2 | **proposed**, not authorized |
| A24A-PARSER | `dbt-core-experimental-parser` installed from its verified wheel (sdist build backend downloads it) | image rebuild authorized | hashed runtime lock, binary equal to wheel RECORD | implemented on the preserved branch; **not integrated** (needs a Dockerfile without the extension stage) |
| FINOPS-M | Common AWS/GCP ledger methodology; manual console observations kept preliminary and unattributed | — | `cost/ledger.json` `methodology`, `manual_observations` | **done (A-21)**; reconciliation pending |
| S01-LOG | S-01 client: HTTP-log dump needed `pytz` and failed silently (A-19.1 item 6) | — | DuckDB 1.5.6 suite green with and without `pytz`; guard checks unchanged | **fixed (A-20)**, doc 38 §2; DuckDB suite stays an S-02B entry check |
| EEF-20 | Recurrence prevention for EEF-17 (A-19.1): a repository sanitization rule applied **before** public evidence is persisted; detects resource identifiers, operation names and caller IPs per the policy of doc 37 §4; preserves metrics and the structures the analysis needs; fails safe when sanitization cannot be guaranteed; synthetic regression tests | EEF-17 | outside the kit 1.0.0 shared parts (no silent core change; a kit change would be a new kit version); DuckLake synthetic file names allowlisted; no exposed value in tests | **implemented (A-20)**: `tools/security/evidence_sanitizer.py`, adversarial and EEF-17 regression tests (doc 38 §4); stays a mandatory S-02B entry check; kit 1.1.0 proposal only |
| EEF-EXT | **Conditions of a baseline as an extension** (doc 109, L20): generator time zone, NDC, rounding, separate phases, package digest; rules for comparing | owner brief (2026-12-30) | contract and kit unchanged; old documents valid; conformance green | **done**: PR #89 merged as `3cd1e9b`; taking it into kit 1.1.0 is not authorized |

## v0.5.0 — Functional equivalence (local)

| ID | Item | Acceptance |
|---|---|---|
| 0.5-01 | Equivalence harness (upstream reference + repeat control vs adapted) in free CI | report per case |
| 0.5-02 | Matrix of doc 08 filled for the local level | every row classified, negatives kept |
| 0.5-03 | Local 1x benchmark for timing priors of C1 | durations feed the cost model |

Status (A-22, 2026-12-14): **0.5-01 implemented offline** (doc 41): harness, contract, comparators,
normalization rules, adversarial tests, first local run with a report per case (global verdict not
shown equivalent; blocks kept). The full run is local (reference venv + local runtime image); CI runs
the harness unit, adversarial and published-evidence tests. **0.5-02 not done**: preliminary inventory
in doc 41 §11.

Status (A-23, 2026-12-14): **0.5-02 implemented offline at local level** (doc 42): all 30 rows
classified with 18 fields and local/cloud subresults; 8 equivalent locally, 18 blocked, 1
inconclusive, 1 not executed, 2 not applicable; no measured case diverged; global verdict **not
shown equivalent**. Two independent local rounds of the PostgreSQL/CDC and lakehouse/dbt campaign
(19 cases each, all equivalent) and the 0.5-01 checks with the same Python patch on both sides.
Cloud subresults stay blocked by G-14, S-02B, C1, HAPI and generator gates. The manual CI workflow
for the integration tests is evaluated, not created (doc 42 §2.2).

## v0.6.0 — Security and operational readiness (GitHub configuration)

| ID | Item | Auth |
|---|---|---|
| 0.6-01 | Workflows promoted from templates only at their gates | per gate |
| 0.6-02 | Environments and rulesets applied | G-00 remainder |
| 0.6-03 | Negative and mutation tests for workflows extended to every template | — |

## v0.7.0 — Cloud validation preparation (each step separately authorized)

| ID | Item | Auth |
|---|---|---|
| 0.7-01 | Projects created (no organization), billing linked, budgets, default network removed | G-04 |
| 0.7-02 | Bootstrap apply (state bucket, then migration) | G-05, G-06 |
| 0.7-03 | WIF pool/provider + isolated OIDC check with negative cases; retirement of the test identity | G-07 |
| 0.7-04 | Guardrails apply (SAs, custom roles); level-A negative tests (403s), cross-project isolation tests | G-08, G-09, G-10 |
| 0.7-05 | Image publication by digest | G-12 |
| 0.7-06 | Watchdog in dry-run on GCP, then act on a disposable resource; emergency procedure rehearsed | G-11 |
| 0.7-07 | **Minimal real cleanup validation** (one disposable resource, plan/execute/verify) | G-11 |
| 0.7-08 | **Spikes S-01..S-03 on GCP** (each its own authorization, "spikes" line USD 7.00) | G-14 |
| 0.7-09 | Updated C1 estimate from local timings | G-13 |

## v0.8.0 — Controlled cloud campaigns

| ID | Item | Auth |
|---|---|---|
| 0.8-01 | C1 (doc 14): plan, apply, smoke, minimal functional checks, export, destroy, audit | G-10, G-13 |
| 0.8-02 | Cost reconciliation (after billing settles) | — |
| 0.8-03 | G-A control run at 1x | G-14, Q-14 |
| 0.8-04 | Performance and scalability campaigns (progressive, line USD 15.00) | G-14 each |
| 0.8-05 | Failure, recovery and cleanup campaigns (line USD 10.00) | G-14 each |
| 0.8-06 | **Q-13:** Cumulative control-plane cost tracked in `cost/ledger.json` and projected against its USD 3.00 line; acceptance: ledger test; monthly projection | — |
| 0.8-07 | **Q-13:** Budget-consumption projection across all lines after each campaign; acceptance: report per campaign | — |
| 0.8-08 | **Q-13:** Definitive shutdown procedure: export evidence, verify no active campaign (registry, inventory, lease), remove campaign project, then the control mechanisms last; watchdog and cleanup never removed while campaign resources exist; acceptance: dry-run rehearsal offline; real run under its own gate | G-15 |

## v1.0.0 — Reproducible GCP implementation

Consolidated documentation, reproduction instructions, limitations, results and article material;
release under G-15. No definitive comparative conclusion before equivalent campaigns ran on each
cloud.
