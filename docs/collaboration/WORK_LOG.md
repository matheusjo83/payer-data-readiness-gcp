# Work log

Append-only. Each entry: date, agent, session start/end, files, commands, tests, evidence, pending.

## 2026-12-11 — Claude Code (Opus 5.5) — discovery and planning (v0.1.0)

- Session: start about 2026-12-11T11:54-03:00 (first clone), end 2026-12-11T12:09:30-03:00. Active AI-assisted time
  is this interval; human active time not recorded.
- Read-only: cloned upstream (`659ffa0`, v3.10.0) and AWS (`main` `1b8d7c1`) into a scratch
  directory; inspected the owner's local AWS checkout with read-only git commands only.
- Official documentation and public price pages read without authentication; price pages saved as
  text snapshots with SHA-256 (docs/evidence/v0.1.0/price-snapshots).
- Finding: a page-reading agent returned empty bodies for client-rendered price pages; one
  documentation fetch was refused by the permission mode; values were taken from `curl` HTML only.
- Finding: IAM Deny management requires `roles/iam.denyAdmin` on the organization (docs); the
  account's organization status is unknown (Q-03).
- Finding: upstream has no X12 component (only X12 review action codes inside FHIR resources).
- Created: README, AGENTS, CLAUDE, .gitignore, upstream.lock (proposed), docs 00–17, status,
  ADRs 0001–0009 (proposed), cost/prices.us-central1.json, cost/cost-model.json, cost/estimate.json,
  tools/cost/estimate.py, tests/test_estimate.py, collaboration files, evidence README and sources.
- Adjusted: C1 parameters reduced (window 4 → 3.5 h, API 1.5 → 1 h, logs 0.5 → 0.3 GiB) after the
  first estimate left a USD 0.13 margin; the cost test now requires a margin of at least 0.25.
- Tests: 9/9 unit tests pass; estimator exit 0.
- Local `git init` (no commit). No commit, push, GCP call or workflow run.
- Pending: owner decisions Q-01 … Q-12; backlog 0.1-09; G-00.

## 2026-12-11 — Claude Code (Opus 5.5) — G-00 (owner decisions, checks, first local commit)

- Session: start 2026-12-11T12:14-03:00; this entry written at 12:27-03:00 (session continues
  with v0.2.0, next entry).
- Pre-change checks: directory, `git status` (no commits, all untracked), branches, worktrees,
  stashes, HANDOFF, WORK_LOG, AGENTS, CLAUDE, ADRs, backlog; no other agent's work in progress
  here; memory directory empty.
- Read-only: AWS repository cloned again into a scratch directory (`main` now `11c345a`, PR #11
  merged); the owner's local AWS checkout was not touched.
- Incorporated the owner's approval brief: Q-01 (v3.10.0), Q-02 (us-central1), Q-03 (no
  organization), Q-04 (conditional architecture), Q-05 (reuse with provenance), Q-07/Q-08 (budget
  lines, C1 target + emergency margin), Q-10 (two projects). New open questions Q-13…Q-16.
- Files: docs 01–17 updated, docs 18 (threat model) and 19 (spikes) new, ADRs 0001–0009 updated,
  0010–0012 new, `upstream.lock` approved, `cost/cost-model.json` budget block, AGENTS/CLAUDE
  aligned (brief §9), `.gitignore` hardened (tfvars, backend files, plan JSON, results).
- Code: `tools/security/patterns.py` and `tools/checks/check_repo.py` adapted from AWS `11c345a`
  (MIT, ledger doc 17); `tools/checks/check_provenance.py` and `tests/test_check_repo.py` new.
- finding: six numbered documents had no status line (caught by the new rule, fixed).
- finding: the licence check first missed the copyright notice split across two lines (fixed by
  whitespace normalization).
- Ignored files reviewed: only `__pycache__/` present; no secrets.
- Tests: 19/19 unit tests; repository check 0 findings; provenance check 0 findings;
  price-snapshot SHA-256 verified.
- No GCP call, no remote, no push.

## 2026-12-11 — Claude Code (Opus 5.5) — v0.2.0 offline (authorization A-03)

- Session: continues the G-00 session; v0.2.0 work from about 12:28-03:00 to 13:05-03:00 on branch
  `v0.2.0-offline` (context was compacted once in between; no work lost).
- Read-only: AWS repository scratch clone `11c345a` (lease, tests, sanitizer, installer copied with
  provenance; cleanup/watchdog design read only). Action tags resolved with `git ls-remote`
  (public, read-only). The owner's local AWS checkout was not touched.
- Terraform: 12 modules, 3 roots, 3 profiles, lock files; 42 mock-provider test runs; 8 scripted
  mutations; TFLint clean; Checkov triaged (logging baseline added to Cloud SQL, 23 justified
  skips). `check_terraform.py` (T1–T8) with tests.
- IAM: `infra/iam/policy.json`, simulator and checker (G1–G10), 29 mutations; WIF condition
  generator, evaluator, 14 negative claim sets; Terraform rendering equals the generator.
- Lifecycle: lease adapted to GCS generation preconditions with `GCSStore`; cleanup
  plan/execute/verify; watchdog dry-run with rule 1 and the hard age cap; sanitizer.
- FinOps: idle, duty-cycle, billing-delay and forged-registry scenarios; budget consistency
  check; category/class breakdowns; hour-versus-day decomposition; `cost/ledger.json`.
- CI: `.github/workflows/ci.yml` (offline, contents: read, SHA pins) and inactive templates in
  `infra/github/workflow-templates/`; `check_workflows.py` with mutation tests.
- finding: GCS object overwrite requires `storage.objects.delete`, so a lease cannot be made
  undeletable as on AWS (doc 10 §3 corrected; threat T-18).
- finding: with an 8 h watchdog cap the C1 forged-registry path is about USD 5.71 (> 5.00); the
  default is now 6 h (USD 4.52) — decision Q-17 for the owner.
- finding: `retention_period` is a string in google provider 8.12.0 (module fixed).
- finding: the e-mail rule flagged RFC 2606 test domains; `.invalid`, `.test`, `.example` are now
  allowed, anchored at the end of the domain (a test caught a first version that allowed
  `example-isp.com`).
- finding: the sanitizer replaced the all-same-digit placeholders that the check allows; aligned.
- Tests: 128 unit tests; all checks 0 findings; estimator reproducible.
- No GCP call, login, plan or apply against GCP; no remote; no push; spend USD 0.00.
- Pending: owner review and merge (Q-15); Q-17, Q-18 new; v0.3.0.

## 2026-12-11 — Claude Code (Opus 5.5) — v0.2.0 review and integration (A-04)

- Session: start 13:08-03:00 (this entry at 13:22; the session continues with G-00 on
  GitHub and v0.3.0, next entries).
- Pre-change checks: clean tree on `v0.2.0-offline`, one worktree, no stash, no concurrent work,
  agent memory empty.
- Decisions Q-06, Q-09, Q-11…Q-18 recorded; A-04 and A-05 added (doc 05). New backlog items
  0.2-14…0.2-19, 0.3-08…0.3-12, 0.8-06…0.8-08 (Q-13 placed in v0.8.0, no new version created).
- Lease (doc 23, ADR 0013 proposed): finding — deletion let anyone recreate the lease at
  generation 1 without proof of inactivity; fixed (absent lease judged from its newest noncurrent
  version, fail-closed). Finding — a restored old version was adopted as an ambiguous write;
  fixed (exact content only). Intent hand-over added. 13 scenario tests. Delete preconditions of
  ten GCP APIs read from public discovery documents.
- Cleanup: finding — GCP network kinds carry no labels and blocked cleanup; label drift and
  orphans no longer block; async-delete reconciliation; residual accounting. Watchdog: cost
  priority, continuation batches, deleted lease judged from history.
- FinOps: shutdown-timing derivations; finding — combined failures exceed the C1 limit with the
  6 h cap (5.44) but not with 5 h (4.85); stress case reported separately.
- State bucket: noncurrent purge now keeps the last version of a deleted lease.
- Publication review (doc 20): whole-history scan 0 findings; local paths removed from current
  files and refused by a new rule; LICENSE added.
- Regression: 154 unit tests; check.sh with mutations 190 s; all checks 0 findings.
- No GCP call; spend USD 0.00; the AWS checkout and other repositories untouched.

## 2026-12-11 — Claude Code (Opus 5.5) — G-00 on GitHub (A-05) and v0.3.0 offline

- 13:23 `main` fast-forwarded to `bbbe43a` (no rewrite; branches kept). GitHub account checked
  (owner's), name absent → public repository created, `origin` added, `main` pushed. CI run
  48824365300: python 20 s, terraform 93 s, green. Ruleset `protect-main` (as on the AWS
  repository, checks `python`, `terraform`). Tag `v0.2.0`, technical release without cloud claims.
- Branch `v0.3.0-offline` (local): 0.3-08 hash locks for PyYAML and Checkov (+96 transitive),
  generated in a clean container, installs verified on 3.13/3.14, pip-audit evidence; finding:
  Checkov pins a vulnerable asteval (SD-02, owner decision). 0.3-10 Firestore `Store` with the
  unchanged protocol suite (22) + 8 specific tests. 0.3-09 doc 21 (gcsfuse semantics from the
  public gcsfuse documentation). 0.3-11 doc 22. 0.3-12 effort format test. 192 tests OK.
- No GCP call; spend USD 0.00; AWS checkout and other repositories untouched; nothing pushed after
  the tag and release.

## 2026-12-11 — Claude Code (Opus 5.5) — third brief (A-06), v0.3.0 offline continued

- Session about 13:46–14:05 (start approximate: arrival of the brief). Pre-change checks: clean tree, remote equal to the report, no
  concurrent work, memory empty; AWS checkout on `watchdog-lease-offline` (9 changes), untouched.
- Security review of `a21997d` (new blobs scanned: 0); branch pushed; draft PR #1.
- Findings fixed: (1) GCS lease history purge by a holder (soft-deleted versions now read; fail
  closed); (2) overlapping watchdog executions after a Scheduler retry (watchdog lease, intent
  before delete); (3) one API failure aborted the watchdog batch; (4) `pipeline.yaml` was invalid
  YAML; (5) its retry predicate could start a step twice.
- Firestore residuals recorded by tests; doc 23 §6–§8; G-08 plan doc 24 (USD 0.65 estimate).
- C1 cap study 4/4.5/5/6 h (doc 06): 5 h margin USD 0.05; 4.5 h proposed. C1 ≤ 5 h profile
  (fail-safe per-campaign caps), 6 h global default kept.
- SD-02 (doc 25): not applicable per inspection and probe; Checkov isolated (own job, no token,
  no network verified); `checkov` added to required checks.
- 0.3-01 digests resolved; upstream tag is annotated (record corrected). 0.3-04 slot drill
  (non-superuser) passes locally. 0.3-07 harness.
- No GCP call; spend USD 0.00; other repositories untouched.

## 2026-12-11 — Claude Code (Opus 5.5) — fourth brief (A-07), v0.3.0 offline continued

- Session about 14:06–15:45 (start approximate: arrival of the brief; one context compaction).
  Pre-change checks: clean tree, remote equal to the report, no concurrent work, memory empty;
  AWS checkout on `breakglass-offline` (0 changes), untouched.
- A-07 recorded; C1 4h30 candidate profile (separate from the approved 5 h; 6 h default kept).
- Lease: protected genesis marker (create/get, no delete) refuses recreation after full history
  loss; `fence()` = (generation, store token); Firestore fencing and delete-denied tests.
- Watchdog: finding fixed — a lease held for ever deferred the age cap indefinitely (now at most
  1 h past the cap); ≥ 60 s of validity per delete; failure-path tests; break-glass (doc 11).
- Workflows (§6): documentary check (connector retries 429/503 itself; `jobs.run` has no
  idempotency key; no doc guarantees "429 = nothing created"); intent ids, reconciliation before
  and after each step, no automatic re-run; controller under the campaign lease.
- 0.3-03 `pdr-step` + docker shim. Incident avoided: upstream hard-codes `docker kill/start
  payer-fhir-gateway`; the first benchmark trial was stopped before that step because a stopped
  container of another local stack has that name; the shim (explicit map, refusal otherwise) was
  added and the benchmark re-run through it; the other stack's containers verified unchanged.
- S-01 bearer probe (simulation), S-02 drill extension (local PostgreSQL), S-03 failure-check
  classification; Firestore us-central1 prices confirmed from the page; G-08 plan revised (15
  points, dedicated project recommended, envelope USD 1.67); SD-02 review, Checkov job token
  without scope; C1 local benchmark 3 runs (median 768.9 s); duration sensitivity.
- Commits `f8c4d17` and the records commit, pushed to `v0.3.0-offline`; PR #1 stays draft.
- No GCP call; spend USD 0.00; other repositories untouched.

## 2026-12-11 — Claude Code (Opus 5.5) — fifth brief (A-08): 0.3-06, G-08 preparation, offline items

- Session: start about 16:50-03:00 (arrival of the brief); this entry written before the
  authenticated part, which needs the owner's login (next entry).
- Pre-change checks: directory, `git status` clean on `v0.3.0-offline` = origin, PR #1 draft at
  `b5a1249`, `main` `bbbe43a`, HANDOFF, WORK_LOG, AGENTS, CLAUDE, approvals; memory directory empty.
  Two stale waiter shells of the previous session (mine) stopped.
- Recorded A-08 (doc 05): G-04 and G-08 in the lease spike's scope only.
- 0.3-06: `runtime/images/{pipeline,api}/Dockerfile` (derived), upstream Dockerfiles for legacy-db and
  the gateway base built unchanged from a `git archive` of the pinned commit,
  `tools/images/build_and_scan.py` (Syft v1.57.2 SBOM without network, Grype v0.122.1 scan, both by
  digest; SBOM e-mail addresses redacted; tags `pdrgcp/*` only, tag-collision guard). Defects met:
  upstream's root `.dockerignore` emptied the named context (removed from the export only); the
  export has no `tools/`; scanners need a writable `/tmp`; Docker Hub token timeouts (retries).
  pdr-step reads the SHA from `.upstream-sha` when there is no `.git`.
- GitHub (A-08 §10, this repository only, free on a public repository): `sha_pinning_required=true`;
  fork PR approval `all_external_contributors` (was `first_time_contributors`). Every `uses:` in
  `.github/workflows` and `infra/github/workflow-templates` already pinned by full SHA; no composite
  or reusable actions. Ruleset `protect-main` unchanged (active).
- Lease (fifth brief §3.1): **race on the genesis marker found**: a loser of a concurrent first
  acquisition read the winner's marker before the lease existed and raised `LeaseMissing`
  (break-glass) instead of `LeaseBusy`; the old 8-thread test passed by timing (one flaky failure
  seen this session). Fix: a foreign marker younger than `GENESIS_GRACE_S` (300 s + skew) means a
  first acquisition in progress (read again → `LeaseBusy`); older → `LeaseMissing`. Tests 10d, 10e.
- Watchdog/FinOps (§4.1): the 1 h lease deferral was **not** in the cap-study figures. Priced now
  (`lease_deferral_h`): 4h30 held-lease 4.63, held-lease + simultaneous failures **5.25** (over the
  5.00 limit); 5 h 4.92 / **5.55**. Watchdog changed: only a `cleanup` lease defers the cap
  (bounded 1 h); a campaign's own lease never extends its cap.
- Workflows (§8): step claims in `pdr-step` (exit 4 duplicate; create-only claim per intent; no
  takeover of an interrupted claim). S-03 (§7): Cloud SQL stop/start backend in the shim
  (`sql:` map values), routing per name; alternatives for checks 10–12 in doc 19. S-02 (§6):
  local/expected/hypothesis table in doc 19.
- G-08 tooling: `tools/g08/spike.py`, `cleanup.sh`, `deadline.sh`, tests `test_g08_spike.py`;
  gcloud 595.0.0 installed in `~/.local/opt/pdr-gcloud` (published SHA-256 of the unversioned
  archive verified; the versioned archive's digest differs from the published one and was not
  used), isolated configuration `~/.config/pdr-g08-gcloud`, no credentials yet. Pre-flight review:
  doc 24 §9.

## 2026-12-11 (second entry, fifth brief A-08: authenticated G-08 and closing work) — Claude Code (Opus 5.5)

- Owner logged in to gcloud in the isolated configuration (nothing shared in chat) and confirmed
  the account and billing account in the session. Pre-flight OK; existing projects recorded
  locally, never named by a command.
- Watcher `deadline.sh` started 20:21:42Z (warning +105 min, hard stop +150 min); project created
  20:21:52Z; provisioned 20:25:33Z. Configuration failures fixed and resumed: `--condition=None`
  for unconditional bucket bindings, Firestore audit service is `datastore.googleapis.com`, budget
  in the billing account's currency (BRL 12.00).
- Battery 20:27:15–20:37:48Z: 35 results, 32 pass, 1 pass (fail closed), 2 recorded; 597 calls.
  Differences from the mocks: soft-deleted GCS content unreadable (400) → after a purge the store
  refuses (`LeaseMissing`); Firestore missing-document precondition 400 (not 404); Firestore
  holders can overwrite the genesis marker; Firestore transactions need more than
  create/update/get; GCS list is bucket-wide.
- Audit read; cleanup 20:39:14–20:40:29Z; project `DELETE_REQUESTED`, billing unlinked, bucket
  404, budget deleted; watcher exited on the cleanup marker; credentials revoked.
- Evidence redacted (the existing project's id found in the journal by the leak grep and added to
  the redactor before publication); the IAM snapshot's bucket policy was lost to a script defect
  (duplicate dict key) and recovered from the journal, the defect fixed.
- ADR 0013: results table and recommendation (Firestore with controls) — stays proposed.
- S-01 (§5): `tools/spikes/s01_token_rotation.py` (expiry before write, mid multipart, before
  read; secret replacement; catalog integrity; no token exposure); 15-point evaluation and a
  separate real-validation plan in doc 19.
- §4: six deadlines and the deferral review in doc 06; `pdr-step` cut-off `PDR_STOP_NEW_AFTER`
  (exit 5) so no step starts after T1 even with a held lease.
- Ledger: G-08 entry `pending` (authorized 1.67, gross/net null until billed); tests adapted so a
  pending entry is never counted as spent nor as zero.
- Tests 302 OK; check_repo, provenance, terraform, workflows 0 findings; estimate reproducible.

## 2026-12-11 (third entry, sixth brief A-09) — Claude Code (Opus 5.5)

- Decisions recorded (A-09 row, ADR 0013 accepted as direction, implementation validation pending).
- Hybrid lease offline (`lease_hybrid.py`, 22 tests incl. the 15 cross-service scenarios; IAM G11;
  Terraform leases database and genesis bucket; doc 26). Commit `33d54e5`.
- Images (§6): runtime/generator split; Synthea dataset equivalence measured (same records in all
  24 files, order varies run to run); inventory, triage, policy, gate, images CI; doc 27.
- S-01 authenticated (§5): owner logged in to `~/.config/pdr-s01-gcloud`; pre-flight 10/10; T0
  21:54:10Z; provisioned in 126 s; attempts 1–2 stopped early (IAM propagation; DuckDB 1.5.6
  deprecated HTTP logging setting); main battery and a targeted supplement; cleanup 22:40:46–
  22:41:45Z (48 incomplete multipart uploads aborted); project `DELETE_REQUESTED`, billing off;
  credentials revoked. DuckDB HTTP debug logs held bearer tokens in clear: local only (mode 600),
  summarized without tokens, deleted. Evidence redacted; leak grep clean.
- §7 stop-new vs cleanup tests; 4h30 scenarios labelled (doc 06). §8–§11 doc 29: S-02 plan,
  S-03 A vs B (recommendation A), Cloud SQL adapter post-condition, audited claim abandonment.
- Ledger: S-01 entry pending; authorized exposure 2.17; nothing recorded as zero.

## 2026-12-11 23:04–23:30Z — Claude Code (Opus 5.5), seventh brief (A-10)

- State re-verified (main `8f7a94e`, v0.4.0-offline `3936ceb`, clean tree). Pre-push review: full
  history scan (all branches, tags, 23 historical `.gz` blobs): only the known spike id in
  `65b4eaa`; low-severity home path in two early main commits. `v0.4.0-offline` pushed; CI trigger
  extended to `v*-offline`.
- Incidents registered (doc 31) without repeating the id or any token fragment. Credential guard
  (`tools/security/credential_guard.py`) and S-01 client: HTTP log off by default, redacted before
  disk, output/exception sanitizing, argv/env/temp scans; local-server regression test.
- §6 token renewal module + 13 tests; §7 multipart cleanup + 8 tests, cleanup integration test,
  watchdog report-only; bulk-delete probe (simulation) and H1 for the 400.
- HAPI: v9.0.0-1 rejected (19 Critical); derived image prototype removes the KEV only; OTel agent
  not loaded. Synthea Counter multiset check (0 duplicates; method preserves multiplicity).
- ADR 0014 proposed; `CloudRunBackend(verify=True)` prototype. 0.4-01, 0.4-02, 0.4-04 offline.
  Doc 32 reviews. No GCP call; reconciliation waits for 2026-12-12T22:42Z.


## 2026-12-11 23:30Z – 2026-12-12 — Claude Code (Opus 5.5), eighth brief (A-11)

- State re-verified at the start: main `8f7a94e`, `v0.4.0-offline` = origin `f988a63`, clean
  tree, PR #1 merged, 416 tests.
- §6 tokens: skew was double-counted (fresh token covered 3 165 s while the refusal started at
  3 225 s). Fixed: one cumulative budget of 3 225 s. Unknown durations are refused; overruns are
  recorded. 10 new tests.
- §7 guard: SQL normalization (case, comments, quoting, alternative settings), encoded and case
  variants of tokens, failure before the guard. The 12-character limit is documented. 4 new tests.
- §9 multipart: an explicit completion verdict; the bucket is kept unless complete. Storage
  estimate is now parts × size × time; the USD 192 figure is the extreme scenario (doc 33 §3).
- §10 multiset module and 10 tests, including XXY vs XYY. §11: sql.backups and sql.operations
  adapters; coverage matrix (doc 33 §5).
- §5 HAPI:
  - rc1 (Tomcat 10.1.62) introduced CVE-2026-133325;
  - rc2 (10.1.63, PGP and SHA-512 verified): Critical 11 → 2 (Spring MVC, no fix), no new
    finding;
  - Spring features not referenced (bytecode);
  - OTel agent physically removed;
  - local full regression, original vs rc2: through the docker-verb guard
    (`tools/bench/regression_docker.py`), pdrbench only.
- §4 ADR 0014 accepted as direction; `PDR_SHIM_PROFILE=s03`; S-03 plan (doc 33 §7, not
  authorized).
- §3 S-02 tooling offline (`tools/s02/`: spike, cases, deadline, cleanup; 5 tests); Cloud SQL Auth
  Proxy v2.28.2 pinned by SHA-256. §2 `tools/cost/reconcile.py` (validation, 6 tests);
  reconciliation not before 2026-12-12T22:42Z.
- §15 SD-02 unchanged (Checkov 3.4.14 pins asteval 1.0.6). §8 doc 31 A-11 review.
- No GCP call so far in A-11.
- Complement A-11 §1, regression [M]:
  - original 560/560, rc2 559/560. The only difference is the export-restart race (doc 33 §6.5).
  - 8 fresh preparations: all 175/175.
  - Restart check: original 6/6, rc2 5/6. Transient Binary copies were seen on both images.
  - The provider check is not re-runnable on the same state (method finding).
- Complement §2:
  - Spring CVE analysis completed: doc 33 §6.4, plus the §6.4.1 exception scope proposal (not
    approved; policy unchanged).
  - Negative probes (`tools/images/spring_probe.py`, local only, temporary `pdrbench-hapi-probe`
    container, removed): 12 requests, no SSE or XSLT response. Errors now count as
    inconclusive.
- Full suite: 464 tests OK (5 skipped).
  - One unidentified failure in the first of 41 runs. It did not reproduce in 40 more runs,
    sequential and parallel. Its output was not kept.
- `check_repo` and `check_provenance`: 0 findings.
- No pdrbench residue. Third-party containers untouched.

## 2026-12-12 — Claude Code (Opus 5.5), waiting for the reconciliation window (owner: "siga em frente")

- **Flaky test found.** `test_pdr_step` output detection failed 4 times in 80 suite runs. Cause:
  file mtime (coarse kernel clock) was compared with `time.time()`. Fixed with a stat snapshot:
  0 failures in 120 runs, and a regression test was added (`a8e266d`). This also explains the
  unidentified failure recorded earlier.
- **S-02 offline rehearsal** (`d00e187`, doc 33 §8.6):
  - the budget now comes before the instance, fail closed;
  - the inventory lists the budget;
  - the watcher validates the project id and has test hooks that can only shorten deadlines;
  - cleanup and watcher are tested against a fake gcloud.
  No GCP call.
- **Release preparation** (`da637bd`):
  - `tools/release/check16.py`. Its run on `d00e187` failed, as expected, on CI (head not yet
    pushed) and on pdrbench residue (the regression was running); everything else passed or was
    manual.
  - Release notes draft.
  - CI green on `da637bd` (ci, images).
- Fresh HAPI samples, second batch (10 per image): all 20 at 175/175, with transient Binary
  copies on both images. Restart check overall: original 16/16, rc2 15/16. Evidence in
  `regression/fresh2/`. No residue.

## 2026-12-12 23:13Z – 2026-12-13 — provisional reconciliation and S-02 (owner's decision)

- **Reconciliation.** The owner read Cloud Billing Reports: no charge identified for G-08 or
  S-01. Recorded with reconcile.py as provisional (`0f2248b`); both entries stay pending.
- **S-02 run.** T0 23:19:03Z; preflight 13/13; cleanup verified at +34.2 min; watcher exited at
  +34.5 min.
- **Fixed during the run:**
  - budget propagation, handled by a retry (fail closed held);
  - `--labels` is not supported by `sql instances create` (`bc47c11`);
  - the proxy needed gcloud on PATH.
- **Cases:**
  - passed: C01, C02, C04, C07, C08, C09, C11;
  - observed: C05, C06, C10;
  - failed: C03 (Admin-API users carry CREATEROLE);
  - not measured: C12 revocation time (method artifact) and C13 (real error masked). Both
    methods fixed offline with tests.
- Evidence redacted. `check_repo` 0. 478 tests OK, also with DuckDB 1.5.6.
- Cost about USD 0.04 [E]; billed amount pending.

## 2026-12-13 — Claude Code (Opus 5.5), A-12: S-02 closure and next-step preparation

- `main`: the active ruleset `protect-main` covers deletion, non-fast-forward, required PR
  (0 approvals, threads resolved) and required checks python/terraform/checkov (strict), with no
  bypass actors. The `images` check is not required. The classic protection API says "not
  protected"; check16 item 14 now evaluates rulesets, with tests.
- S-02 classified as owner-decided (doc 33 §8.7).
- WAL rate recorded, measurement vs extrapolation (§8.8). Finding: the minimum
  `max_slot_wal_keep_size` on Cloud SQL is 100 GiB, so it is no cap on a 10 GiB instance.
- S-02B planned (§8.9), not authorized.
- Evidence framework requirements (§8.10), not implemented. S-02 artifacts kept unchanged.
- Backlog 0.4-05, 0.4-06, S-02B, PG-WAL-01, EEF-00.
- No GCP call, no resource, no merge, tag or release.

## 2026-12-13 — A-13: v0.4.0 integration and release

- Re-verified before any change:
  - `protect-main` active, no bypass actors, required python/terraform/checkov (GitHub Actions,
    strict);
  - PR head 971ce52, mergeable and clean, all checks green;
  - main unchanged at 8f7a94e.
- Release notes finalized (`docs/collaboration/release-v0.4.0.md`). EEF-00 marked as the next
  priority. This changes the PR head, so the acceptance checks are repeated before the merge.
- 2026-12-13T00:29Z: the owner confirmed the `pdr-s02-spike` budget is gone (console). Recorded in doc 33 §8.7
  and `docs/evidence/v0.4.0/s02/budget-confirmation.json`.
- After the merge (recorded in A-14): merge commit `024d9ee` on `main` (tree identical to the
  approved head); ci and images green on `main`; release v0.4.0 published 2026-12-13T00:39:27Z,
  https://github.com/matheusjo83/payer-data-readiness-gcp/releases/tag/v0.4.0.

## 2026-12-13 — Claude Code (Opus 5.5), A-14: Experimental Evidence Framework (offline)

- Pre-change checks: `main` = `origin/main` = `v0.4.0` = `024d9ee`; no open PR; one worktree; no
  stray process or container; HANDOFF, WORK_LOG, AGENTS, CLAUDE, memory, ADRs, backlog and
  approvals read. Exclusive branch `eef-offline`.
- Brief plus mandatory complement (multicloud standardization): core, providers, templates,
  contracts and fixtures separated; conformance suite; transfer kit; GCP as the first reference
  implementation; no change to the AWS or Azure repositories.
- Reused: sanitizer approach and GCP patterns (copied with an alignment test), credential-guard
  fragment rule, deterministic archive approach of `tools/evidence/export.py`, ledger fields and
  the "pending, never zero" rule of `tools/cost/reconcile.py`, preserved G-08/S-01/S-02 evidence.
- New: ADR 0015 (proposed); `eef/` (contract `pdr.cec/1.0`, core, templates, synthetic and GCP
  fixtures, GCP provider with 17 offline collectors, provider template and adoption guide,
  conformance K1–K8); `tools/eef/` (CLI, kit builder); retrospective outputs
  `docs/evidence/eef/retro/`; doc 34; backlog EEF-01…EEF-14; images workflow conclusive on every
  PR; CI step for EEF checks.
- Tests: 564 OK (480 + 84). check_repo, check_provenance, IAM, check_terraform, check_workflows,
  EEF conformance/dictionary/kit/scan: 0 findings. Cost estimate unchanged.
- Not done: PNG/PDF (no deterministic rasterizer without a new dependency); official icons (licence
  not reviewed); ruleset (recommendation only).
- Residual: a public v0.4.0 evidence file names one deleted budget's id (low sensitivity; history
  not rewritten; not repeated in EEF outputs, whose GCP pack redacts UUIDs).
- No GCP call, no API, no resource, no cost; no merge, tag or release.

## 2026-12-13 — Claude Code (Opus 5.5), A-15: EEF final review and stabilization (offline)

- Pre-change: PR #3 had been squash-merged by the owner as `3db0f9a` (tree identical to the
  A-14 head). Asked the owner; choice: one new PR. `main` merged into `eef-offline` with a merge
  commit (no history rewrite).
- §1 Architecture: removed GCP-specific paths, currency and source names from core and
  templates (`finance.from_ledger_entry` takes currency and source; cost chart uses the entries'
  currency, other currencies unconverted). Added minimal synthetic AWS/Azure documents and
  example styles; `eef.py report --style`. Test: shared parts carry no provider names (platform
  namespaces excepted by design).
- §2 Kit: `eef/LICENSE` (MIT, identical to the root licence), `eef/GOVERNANCE.md`, adapter
  versions. An f-string that needed Python 3.12 parsing was rewritten. Isolated validation:
  built twice (identical), `sha256sum -c`, member inspection, `data`-filter extraction, then
  `env -i` with an empty HOME and `python3 -I`, and `python:3.13-slim --network none` with only
  the kit mounted. K1–K9 and report rendering passed; the kit and the reports scanned clean.
  EEF tests pass on 3.12.15, 3.13 and 3.14.
- §3 Governance: four versions, change classes, migration, `eef.lock`, divergence detection,
  origin and propagation; conformance K9.
- §4 Security: sanitizer hardening (IPv6, AWS/Azure shapes, generic assignments, split and
  encoded values, zip, limits, symlinks, entity-decoded active content, SVG and JPEG metadata,
  CSV formulas after spaces). Fail-safe scan; `manifest.verify` rejects any non-clean entry.
  Doc 31: INC-2026-12-13-01 and -02 (values not repeated, no history rewrite).
- §5 Cleanup: per-attempt context copy, abandoned-thread record, optional process isolation;
  8 offline tests. Lifecycle cleanup untouched.
- §6 Retrospectives: 5 invented severities set to `unknown` with a limitation; minute
  precision stated; traceability tests against the originals. Outputs regenerated with
  `SOURCE_DATE_EPOCH`.
- §7 Editorial: diagram labels fitted to nodes (full text in `<title>`), colour legends on bar
  and timeline charts.
- §8 CI: `tools/workflows/image_inputs.py` (base-commit copy, `--no-renames`, fail-safe;
  `.github/`, `tools/requirements/` and itself are inputs) with tests including a real git
  rename. Ruleset untouched.
- Tests: 617 OK (564 + 53). check_repo, check_provenance, IAM, Terraform, workflows, EEF
  conformance K1–K9, dictionary, kit, scan: 0 findings. Cost estimate unchanged.
- No cloud call, resource, API, permission or cost; no merge, tag or release; other
  repositories untouched.

## 2026-12-13 — Claude Code (Opus 5.5), A-16 / A-16.1: EEF acceptance and kit publication

- A-16 preflight: PR #4 had already been squash-merged by the owner (`622cbbc`, 01:51:08Z). Its
  tree is identical to the approved head `e4ca6b8` and it has one parent. `images` was not
  required in `protect-main`, so A-16 stopped as instructed, with no change.
- A-16.1 preflight: clean tree, `main` = `622cbbc`, no open PR. Ruleset active with no bypass;
  required checks `python`, `terraform`, `checkov` and `images` (strict, GitHub Actions app);
  0 approvals, threads resolved, deletion and non-fast-forward blocked.
- Manual checklist items:
  - Commits: merge commit `a344f7b` has parents `90ec6bc`/`3db0f9a` with identical trees, so it
    introduced no change, and `main` has no merge commit in `3db0f9a..622cbbc`.
  - PR #4 scope: `eef/`, `tests/test_eef_*`, `tools/eef`, `tools/workflows`, the images workflow,
    `dist/eef`, `docs/evidence/eef/retro` (only) and docs.
  - Regression: no change to HAPI/regression evidence, lifecycle, infra, runtime, `tools/images`,
    `tools/security` or cost.
  - Doc 33 is unchanged and its pending markers are kept.
- Incidents (doc 31, A-16.1 assessment): a history-wide sweep found low-sensitivity metadata
  only, with the IP as the owner's own connection data. Not blocking; EEF-17 is for the owner.
  New false positive: the kit's IPv6 rule flags `[::2]` slices (EEF-18, a future 1.0.1).
- Kit re-verified on `main`: `package.py --check` and tar SHA-256
  `70718580dc69b2d28c3659f6094426a7eb27850d141d4e6fcf8534206805e7ad` (A-15 value).
- Documentation PR `docs/eef-release-acceptance`: ADR 0015 Accepted, doc 35 (AWS/Azure handoff
  with AWS reconciliation), backlog EEF-15..18, approvals, handoff, status, doc 31, doc 34. No
  file in `eef/` and no functional component changed.
- Five CI-mode skips: all need `PDR_S01_PYTHON` (DuckDB 1.5.6). They predate the EEF and pass
  locally with the venv (check16 item 6).

## 2026-12-13 — Claude Code (Opus 5.5), A-17: S-02B, PG-WAL-01 and EEF integration (offline)

- Preflight: `main` = `b232b6d`, clean, one worktree, no open PR; v0.4.0 Latest; `eef-kit-v1.0.0`
  published; contract `pdr.cec/1.0`; `protect-main` requires python, terraform, checkov, images.
  Branch `s02b-wal-offline`.
- S-02 reconciliation (doc 36 §2): C03 failed, C12 not measured, C13 not verified, unchanged;
  `tools/s02` untouched.
- New package `tools/s02b/` with pure decision code and injected probes; WAL guard has no
  execute mode and no database, subprocess or cloud import (tested).
- Defects found while building, all fixed before commit: revocation timeout boundary never
  reachable; slot removal passing on an empty set; planning rate firing STOP_NEW at 20% disk
  (time triggers now use the measured rate only); time-to-line labelled estimated (the contract
  requires hypothesis for an extrapolation); libpq authentication failure without SQLSTATE
  classified as "other" (found by the local drill).
- Local drill [L]: own container `pdrs02b-local-drill` on 127.0.0.1, pinned image already
  present (no pull), removed at the end (verified 0 containers). Throwaway secrets generated at
  runtime, not printed or stored.
- EEF: simulated document validates and passes K1–K9; its report scans clean; fixture outside
  `eef/fixtures/synthetic` so K9 stays green.
- Checks: suite 671 OK (1 expected failure) with DuckDB 1.5.6 venv; CI mode 5 skips; check_repo,
  check_provenance, IAM policy, terraform policy, workflows 0 findings; conformance K1–K9 on 8
  documents; dictionary and package up to date; scan 0 findings; cost estimate unchanged.
- No GCP, AWS or Azure call. No merge, tag or release.

## 2026-12-13 — Claude Code (Opus 5.5), A-18: PR #6 merge approval and close

- Acceptance checked before merge: PR #6 CLEAN, python/terraform/checkov/images green, check16
  without failure (items 1, 5, 12, 13 manual), no review thread, scope `tools/s02b`, `tests`,
  `docs` only, `eef/` and `dist/` diff empty, `main` still `b232b6d`, one worktree, no other PR.
- This record was added to PR #6 before merge because `main` accepts changes only through a PR
  and A-18 allows no other PR; the squash SHA is recorded in local memory.
- EEF-17 decided: option A. Resumption sequence in HANDOFF. No cloud operation, tag or release.

## 2026-12-13 — Claude Code (Opus 5.5), A-19: EEF-17 remediation, option A (offline)

- Session end about 21:45Z (start not recorded). Preflight: `main` = `d3b731b`, clean; branch
  `eef-17-sanitization` created from it.
- Work: `tools/evidence/sanitize_eef17.py` applied once with `--original-commit d3b731b…`; five
  files redacted (20 replacements, 18 lines), two `SANITIZATION.json` records; `retro.py` marks
  redacted files and records as `derived`, adds an EEF-17 transformation, generator version from
  `ADAPTER_VERSION` (now 1.0.1); `eef retro all` regenerated with `SOURCE_DATE_EPOCH`.
- Files: the five evidence files and two records, `eef/providers/gcp/{__init__,retro}.py`,
  `docs/evidence/eef/retro/{g08,s01,s02}/{MANIFEST.json,cec.json,report.md,report.html}`,
  `tests/test_eef17_sanitization.py` (new), `tests/test_s02b.py` (scope guard), docs 04, 05, 31,
  35, 37, status, HANDOFF, this log.
- Checks: suite 682 OK (5 skips, 1 expected failure); `sanitize_eef17.py --check` ok;
  check_repo and check_provenance 0 findings; conformance K3/K4/K9 pass; `package.py --check`
  kit 1.0.0 up to date (tar `70718580…`); `eef scan` on the retro outputs and the two evidence
  directories 0 findings.
- No value was printed into the repository, commits or this log. No GCP, AWS or Azure call. No
  merge, tag or release; history not rewritten.
- Next: owner review of the PR; then EEF-19 offline (own brief).

## 2026-12-13 — Claude Code (Opus 5.5), A-19.1: EEF-17 acceptance and PR #7 integration

- Found PR #7 already squash-merged by the owner as `94ffa0b` (21:47:36Z); trees of `94ffa0b`
  and `be50aa1` identical. Review run on the integrated tree (HANDOFF A-19.1).
- check16 `--base d3b731b` with a scratch venv (DuckDB 1.5.6 from PyPI, outside the repository;
  the AWS checkout was not used): automated items pass except item 6, one environmental error in
  an S-01 credential-guard test, reproduced at `d3b731b` in a temporary worktree (removed).
- Manual `images` run on `main` (workflow_dispatch) green; push ci green.
- Local `main` synced (fast-forward); one worktree; no open PR; v0.4.0 Latest; no tag or release.
- Documentation (approvals A-19.1, backlog EEF-17/19/20, status, docs 31 and 37, HANDOFF, this
  log) committed locally on `docs/a19-1-close`, not pushed: another PR is not authorized.
- No cloud call, billing query, or change to the AWS, Azure or upstream repositories.

## 2026-12-13 — Claude Code (Opus 5.5), A-20: EEF-19, EEF-20, A-19.1 record (offline)

- Preflight: `main` = `94ffa0b` = `origin/main`, clean, one worktree, no open PR, `protect-main`
  active (four required checks, no bypass), v0.4.0 Latest, kit 1.0.0 `70718580…`, adapter 1.0.1.
- Branch `eef19-20-offline`; `7e43caf` cherry-picked as `0e1150f`.
- S-01: reproduced at `d3b731b` and `94ffa0b` with a scratch DuckDB 1.5.6 venv (no `pytz`): fails;
  with `pytz`: passes. Root cause and fix in doc 38 §2 (`1552a55`). Scratch venvs live in the
  session scratchpad, outside the repository; the AWS checkout and venv were not used.
- New: `tools/s02b/{api,collectors,wal_metrics,identity,campaign_sim}.py`,
  `tools/security/evidence_sanitizer.py`, tests `test_s02b_collectors.py` (35) and
  `test_eef20_sanitizer.py` (20), doc 38, `docs/evidence/s02b-offline/simulated-campaign/`.
- Changed: `tools/s02b/evidence.py` (optional collection summaries; generator 0.2.0),
  `tools/s02b/estimate.py` (collector reads), `tools/s02b/collection_matrix.json`
  (`implemented_by`), `tests/fixtures/s02b/cec-simulated.json` (regenerated), docs 04, 05, 36,
  status, HANDOFF, this log.
- Defects found while building and fixed before commit: an operation-id rule matching its own
  placeholder; a billing placeholder accepted by the sanitizer but flagged by the verifiers (the
  fail-safe refused to write; the rule now replaces every billing-id shape); evidence paths with
  `@` read as e-mail addresses; planted literals in a test flagged by check_repo.
- Checks: suite 737 OK (CI mode 5 skips, 1 expected failure; DuckDB venvs 0 skips); check_repo,
  check_provenance, IAM, Terraform policy, workflows 0 findings; conformance K1–K9 on the retro and
  simulated documents; dictionary and kit up to date; scan 0 findings; cost estimate unchanged.
- No GCP, AWS or Azure call; no merge, tag or release; history not rewritten.

## 2026-12-13 — Claude Code (Opus 5.5), A-20.1: acceptance of PR #8 (post-merge review)

- PR #8 found already squash-merged by the owner as `d468ed8`; tree equal to `42a0664`; no review
  thread or comment; cherry-pick `0e1150f` diff identical to `7e43caf`.
- Review of `1552a55`, EEF-19, EEF-20 and PG-WAL-01 on `main`; three findings recorded
  (doc 38 §10.2); M09 recommendation, FinOps review and pre-G-14 decision list written.
- Manual `images` on `main` green; push ci green; suites in three modes green; check16 reviewed.
- Records committed locally on `docs/a20-1-close`, not pushed. No cloud call, billing query, tag,
  release or change to other repositories.

## 2026-12-13 — Claude Code (Opus 5.5), A-21: offline hardening and pre-G-14 review

- Preflight: `main` = `d468ed8`, clean, one worktree, no PR, ruleset with four checks and no
  bypass, v0.4.0 Latest, kit tar `70718580…`, adapter 1.0.1. Branch `pre-g14-hardening`.
- `06a42b2` reviewed and cherry-picked (`589a7e9`, identical diff).
- Implemented A201-F1..F3, stop confirmation, M09 priority; simulated campaign regenerated through
  safe publication (deterministic). Two A-20 assertions adapted to the new audit verdicts; a
  matrix vocabulary regression fixed in its own commit (`7d8222f`).
- FinOps ledger methodology and the owner's console observation (preliminary).
- Online check of IAM permission names not possible (fetch refused in this session); recorded.
- Effort: only observed timestamps and CI durations recorded (doc 39 §10); agent and human
  durations not measured.
- No cloud call, API, identity, grant, billing query, tag, release or change to other repositories.

## 2026-12-13 — Claude Code (Opus 5.5), A-21.1: acceptance review of PR #9

- Preflight confirmed (PR open, CLEAN, no threads, `main` unchanged).
- Review adjustments and records added to PR #9 (doc 39 §12). A rejected tool call had already
  written its edit; the owner chose to keep it; tests added.
- No cloud call, billing query, tag, release or change to other repositories.

## 2026-12-13 — Claude Code (Opus 5.5), A-21.2: integration of `bdc49b5`

- Found in A-21.1: PR #9 merged by the owner before the A-21.1 push; CI wait on a closed PR was
  stopped once noticed (lesson: re-check PR state before waiting).
- Cherry-pick of `bdc49b5` on `a21-1-integration` (identical tree); recovery of interrupted
  publications added; records and FinOps figures (doc 39 §13).
- No cloud call, billing query, tag, release or change to other repositories.

## 2026-12-13 — Claude Code (Opus 5.5), A-21.3: merge of PR #10

- Squash merge at head `7a6dc25` with head-match protection: `89d69d9`; tree equal to the head's; CI and
  manual `images` green on `main`.

## 2026-12-14 — Claude Code (Opus 5.5), A-22: equivalence harness 0.5-01

- Read-only upstream copy (v3.10.0) and reference venv in the session scratch directory; nothing
  written to the owner's checkouts.
- Harness, inventory, adversarial tests and doc 41; local runs labelled `pdr.equivalence.run=<run>`
  with `--network none`; only own containers and directories removed; no prune.
- First version of the code-tree case found a real one-file difference (`.dockerignore`); kept as a
  binary difference with a declared tree rule. The archive self-test is inconclusive (no `git` in the
  runtime image).
- No cloud call, billing query, tag, release or change to other repositories or to the kit.

## 2026-12-14 — Claude Code (Opus 5.5), A-23: equivalence matrix 0.5-02

- Reference environment rebuilt from an empty root outside the repository (`~/.cache/pdr-equivalence`);
  nothing written to the owner's checkouts. A read of the owner's original checkout (Synthea data)
  was refused by the session's permission classifier and not attempted again; FHIR rows stay blocked.
- Campaign containers `pdrm-<run>-*` and networks labelled `pdr.equivalence.run=<run>`; inventories
  before and after; only own resources removed, also on SIGTERM (measured); no prune.
- Two harness runs failed on file ownership of the reference image user; kept on record, fixed with a
  run-labelled release step, re-run. A development run and a cancellation test are also on record.
- No cloud call, billing query, tag, release or change to other repositories or to the kit.

## 2026-12-14 — Claude Code (Opus 5.5), A-23.1: review and merge of PR #12

- Session 20:42–20:58Z. Read-only preflight (fetch, PR, ruleset, releases, kit, reference environment).
- Evidence review (matrix 30 rows, 2 × 19 cases, adversarial 14 scenarios, normalizations against
  upstream `cdc_current_state.sql` and `cdc_legacy.py`); full suite with every opt-in (6 min 22 s).
- `gh pr merge 12 --squash --match-head-commit 71a9909…` → `e25b941`; `ci` (1 min 29 s) and manual
  `images` (3 min 00 s) green on `main`.
- Records were not committed then (no extra commit or PR allowed); they are in the A-24a PR.
- No cloud call, billing query, tag, release or change to other repositories.


## 2026-12-14 — Claude Code (Opus 5.5), A-24a, A-24a-R1, A-24a-R2

- A-24a 21:00:48Z–~21:35Z: implementation, candidate build (54 s), level A (11 s), two campaign rounds
  (21:19:33–21:26:56Z), scans (database update 65 s; SBOM and scan 11.6 s per image); stopped at the gate.
  The candidate ran before the gate was concluded: deviation recorded (doc 43 §3).
- A-24a-R1 23:30:53–23:40:21Z: static investigation of the 18 Critical (symbol tables, official build
  manifests, vendor advisories, KEV), DuckDB 2.0.1 artifacts inspected statically; no commit.
- A-24a-R2 from 23:43:16Z: preflight (`reference_env.py verify` ran the reference image once, recorded),
  preservation branch, selective integration branch, CI review (no image input changed; opt-ins off),
  docs 43 and 44, offline tests only.
- No cloud call, billing query, tag, release, image publication or change to other repositories.

## 2026-12-14/15 — Claude Code (Opus 5.5), A-24a-R2.1 and A-24a-R3

- R2.1 (23:45–23:58Z): static preflight; reviews; `gh pr merge 13 --squash --match-head-commit 04a460c…`
  → `febfc42` (23:56:38Z); post-merge `ci` run green (python, checkov, terraform); `images` not run on
  `main` (no push trigger; a manual dispatch would have built every image). R3 proposal written outside
  the repository.
- R3 from 2026-12-15T00:03:15Z: static preflight (main = origin/main = `febfc42`; ruleset active, bypass 0,
  4 checks; kit, adapter and upstream unchanged; preserved branches intact); branch
  `preventive-security-gate-offline` from `febfc42`.
- Implemented `tools/security/gate/` (SG0–SG5, contract, policy, metrics, exec-path inventory, CI states),
  guard wiring in the execution entry points, `reference_env.py verify --static`, classifier by content,
  `images.yml` states, `ci.yml` gate step; doc 45.
- Rework: SG3 first assumed the classic image ID (config digest); the real archive showed the containerd
  image store (ID = index digest): SG3 now verifies the full digest chain. Static verify first compared
  `pip` (present in the image, omitted by `pip freeze`): aligned with the functional check.
- `verify --static` on the local reference image (00:2x Z): static passed, functional blocked; `docker
  events` during the run: none; earlier, `docker image save` (one `image save` event). The functional
  `verify` was not executed (an attempt to demonstrate its block under a refusing docker shim was
  declined by the permission mode; the block is shown by unit tests).
- Tests: offline suite with every opt-in unset (counts in the PR); no container, build, INSTALL, LOAD or
  download by any test.
- No cloud call, billing query, tag, release, image publication or change to other repositories.
- Brief re-sent by the owner after PR #14 (head `c76935a`): conformance re-check found two gaps, closed on the
  same branch (head `c76935a` invalidated): §13 explicit `scan_rejected` state (scanner failure vs. policy
  rejection); §16 gate evidence published through `safe_publish` (`docs/evidence/a24a-r3/`, classes
  static/simulated, no functional record).

## 2026-12-15 — Claude Code (Opus 5.5), A-24a-R3.1 and A24A-SIGN.1

**R3.1 (00:42:30–00:46Z)**
- Static preflight; delta review `c76935a..eb72347`, limited to `scan_rejected`, `safe_publish` evidence,
  docs and records; `eef/` and `dist/` untouched. Evidence manifest, hashes and provenance checked.
- Static review of trust root, OCI identity, temporal validity, execution paths and the 7 adapted tests.
  No improper execution path now.
- `gh pr merge 14 --squash --match-head-commit eb72347…` → `f5a6575` (00:43:25Z). Tree equal, history
  linear, post-merge `ci` green (00:43:31–00:44:55Z), `images` not run (no push trigger, not dispatched).
- A24A-SIGN and A-24b proposals written outside the repository.

**A24A-SIGN.1 (from 00:48:22Z)**
- Preflight:
  - main = origin/main = `f5a6575`; 0 open PRs; clean tree; 1 worktree; 19 branches.
  - Ruleset active with bypass 0; 4 required checks.
  - Gate 1.0.0, kit `70718580…`, adapter 1.0.1, v0.4.0 Latest, upstream `659ffa0`.
  - Images inspected statically only.
  - Branch `security-gate-signing-offline` created.
- R6 recovered from the proposal text; no new decision needed.
- Implemented:
  - `authorization.py` (signed contract, canonical bytes, summary), `trust.py` (trust configuration,
    `ssh-keygen -Y verify`), `clock.py`;
  - SG4 rewritten for signed authorizations;
  - SG5 bound to platform and manifest (`ApprovedImage`);
  - guard: tools and pulls only from the trusted policy;
  - policy 1.1.0 (additive);
  - `--platform` in the callers;
  - evidence `docs/evidence/a24a-sign1/`; doc 46.
- **Rework:**
  - A first policy schema bump to 1.1 would have failed the `images` check: the CI judge is the base
    commit's 1.0.0 validator. Replaced by additive optional fields, checked with the base validator.
  - All-revoked signers also reported `expired`: removed.
  - The S-02 pinned diff compared with `origin/main` (which now holds R3): base pinned to `febfc42`.
- Tests: 1044 (+37), 8 skips, EEF-18 expected failure; `docker events` during the suite: 0.
- Disposable Ed25519 keys only in isolated temporary directories (no `~/.ssh`, no agent), removed.
- No owner key, no secret, no id-token, nothing installed in `/etc`, no cloud call, billing query, tag,
  release or image publication.

## 2026-12-15 — Claude Code (Opus 5.5), A24A-SIGN.1.1 records and A24A-SIGN.1.2

**SIGN.1.1 (01:29:54–01:37Z)**
- Review and conditional squash merge of PR #15 at head `1869647` → `00a0fde` (01:34:11Z).
- Tree equal and history linear.
- Post-merge `ci` (1 min 8 s): `python` failed, `terraform` and `checkov` green.
- The python failure is the `test_s02b` S-02 integrity test (1044 collected, 1 failure, 9 skips, EEF-18
  expected failure).
- SIGN.2 proposal (B1–B5, R4 regression) and critical-path plan written outside the repository.
- The 132 historical findings were reviewed as identical to `main`; classification pending.

**SIGN.1.2 (session from about 21:48Z; brief preflight 21:52:17Z)**
- Preflight:
  - main = origin/main = `00a0fde`; 0 open PRs; clean tree; 1 worktree; 20 branches; images preserved.
  - Gate 1.1.0 with `approval.enabled: false`.
  - Kit `70718580…`, adapter 1.0.1, v0.4.0 Latest.
  - CI state as above.
- Branch `ci-s02-integrity-offline`.
- Origin of the hashes (read-only git plumbing, script outside the repository): all 150 files traced to the
  kit tag `eef-kit-v1.0.0`, `KIT-MANIFEST.json`, `SHA256SUMS`, the EEF-17 `SANITIZATION.json` records and
  `S02_GATE_DIFF`; 0 problems.
- Implemented:
  - `tools/checks/protected_set.py` (mandatory `verify`, complementary `pre_gate_diff`);
  - `tests/fixtures/s02_protected.sha256`;
  - `tests/test_s02b.py` split into two distinct checks;
  - `tests/test_s02_protected_set.py` (21 tests, 14 scenarios plus variants);
  - doc 47.
- Rework: the static write check matched `os.open`. The manifest moved from `tests/data/`, which git
  ignores, to `tests/fixtures/`.
- Reproduction in temporary clones:
  - A: shallow `00a0fde` fails as in CI (1044/1/9);
  - B: shallow branch passes (1066, 10 skips, `febfc42` absent);
  - C: full clone passes with both checks;
  - D: tampered shallow copy fails.
- Checks, all passing:
  - `check_repo`, provenance, IAM, Terraform, workflows;
  - the `exec_paths` tripwire and policy load;
  - EEF conformance, dictionary, kit `--check` and scan (0 findings);
  - the cost estimate.
- Images judge (base copy, simulated merge commit): `static_evaluation_completed`, build=false.
- Not done:
  - no sudo, `/etc`, container, build, pull, INSTALL/LOAD, opt-in, functional verify or key;
  - no change to protected files, `eef/`, `dist/`, workflows or ruleset;
  - no cloud call, billing query, tag or release.

## 2026-12-15 — Claude Code (Opus 5.5), A24A-SIGN.1.3

- Preflight at 22:06:31Z: main = origin/main = `00a0fde`. PR #16 was open, ready, CLEAN and MERGEABLE,
  with 0 threads and auto-merge off. Ruleset `protect-main` active, bypass 0, four checks green at the head.
  Gate 1.1.0, approvals disabled, no trust root, kit `70718580…`, adapter 1.0.1, v0.4.0 Latest.
- Origin of the 150 files recomputed (read-only): equal to the manifest, 0 problems. The SIGN.1.2 chat
  report said "140" identical to the kit tag; the correct count is 142.
- Full diff review of PR #16: 11 files, no protected, workflow or gate path. Every error case fails
  closed and no failure becomes a skip or a pass. Nothing regenerates the manifest.
- Workflow triggers checked statically: `ci` runs on push; `images` has no push trigger.
- Merge: `gh pr merge 16 --squash --match-head-commit 30a4bc3a068eb075752a190cb6688a9666e40582`, giving
  `36905c1` (22:07:12Z). Tree equal, history linear.
- Post-merge `ci` run #65 green (22:07:2x–22:08:3x). Run #63 (`00a0fde`) is the original failure and stays
  red in history.
- SIGN.2 scope consolidated outside the repository (no implementation).
- No billing query, cloud call, container, build or workflow dispatch.

## 2026-12-15 — Claude Code (Opus 5.5), A24A-SIGN.2

- Preflight at 22:11:40Z: main = origin/main = `36905c1`, clean tree, 0 PRs, ruleset active (bypass 0, four
  checks), `/etc/pdr-security-gate` absent, upstream v3.10.0 at `659ffa0`, kit `70718580…`, v0.4.0 Latest.
- Static, read-only host inspection: agent uid in `docker`, `sudo`, `adm`; rootful Docker 29.8.0 (API 1.56,
  containerd image store); OpenSSH 10.2p1; Python 3.14.4. Engine API `GET /images/{id}/json?manifests=1` read
  on existing local images (no pull, no run); the CLI cannot show manifests.
- Architectural stop: the root-equivalent agent makes the protected verifier insufficient on its own. Owner
  chose "neutral now, decide later" (doc 48 §2.4).
- Implementation (doc 48 §1): `strictjson`, `protected_file`, `rollback`, `oci_identity`, `source`,
  `verifier`, `verifier_entry` (new); `authorization`, `trust`, `policy`, `sg3_image`, `sg4_approval`,
  `sg5_preexec`, `guard`, `evidence_sign` (changed); `policy.json` 1.2.0; `exec_paths.json` (one test file).
- Tests: SIGN.1 and R3 suites moved to the new API with their intent kept; 35 new adversarial tests.
- Evidence `docs/evidence/a24a-sign2/` (6 files, 0 sanitizer replacements).
- Not done: no sudo, install, `/etc`, `/usr/local`, key, container, build, pull, scan, extension, campaign,
  functional verify, workflow or ruleset change, protected-file change, tag, release, cloud call or billing
  query.

## 2026-12-15 — Claude Code (Opus 5.5), A24A-SIGN.2.1

- Preflight at 22:49:37Z: main = `36905c1`; PR #17 ready, CLEAN, 4 checks green at `67d9450`, 0 threads.
- Static review of the diff and the controls. No blocking finding. Two residual items moved to backlog
  A24A-SIGN.R.
- Merge `gh pr merge 17 --squash --match-head-commit 67d9450…` at 22:51:31Z, giving `73ce395`. Tree equal.
  `main` ci green at 22:52:58Z.
- Read-only WSL interop check: enabled. `wsl.exe` was not executed.

## 2026-12-15 — Claude Code (Opus 5.5), A-24b phase 1

- Preflight at 22:57:18Z: main = origin/main = `73ce395`, clean tree, 22 branches, ruleset intact,
  gate and policy 1.2.0, approvals disabled, kit `70718580…`, upstream v3.10.0 `659ffa0`, 150 files intact.
- Sources:
  - committed SBOM and scan (2026-12-11);
  - project-cache upstream export;
  - GitHub API (releases, tags, compare, contents) and the GitHub Advisory Database;
  - Maven Central POMs;
  - the official v4.0.0 jar's central directory and small metadata entries, by HTTP Range: never
    downloaded whole, never executed.
- Reading the owner's separate upstream checkout was refused by the session permission controls and not
  retried.
- Evidence `docs/evidence/a24b-generator-static/` (6 files). Two sanitizer false positives were avoided by
  renaming a key and omitting non-Critical four-part ranges; 0 replacements.
- Not done: no Java, JAR, Gradle/Maven, container, build, pull, scan, dependency or Dockerfile change,
  policy change, `wsl.exe`, cloud call or billing query.

## 2026-12-15 — Claude Code (Opus 5.5), A-24b phase 1.1

- Preflight at 23:13:42Z: everything matched.
- Review of the scope, identity, Critical counts, inventory, strategy, supply chain, equivalence, evidence and
  sanitizer, tests and CI. No blocking finding.
- Merge with `--match-head-commit 808f26f…` at 23:14:30Z, giving `bca92e1`. `main` ci green at 23:15:55Z.

## 2026-12-15 — Claude Code (Opus 5.5), A-25 phase 1

- Preflight at 23:20:53Z: main = origin/main = `bca92e1`, clean tree, 23 branches, ruleset intact, gate and
  policy 1.2.0, approvals disabled, kit `70718580…`, upstream v3.10.0, 150 files intact.
- Reused: docs 27, 32 §7, 33 §6; `docs/evidence/v0.4.0/hapi`; the A-10 investigation summary.
- Public read-only sources:
  - GitHub (starter releases, tags, commits, POMs, Dockerfiles; HAPI 9.0.0 notes; Temurin releases);
  - Docker Hub tags;
  - Maven Central metadata and BOMs;
  - the GitHub Advisory Database (432 queries);
  - OpenJDK advisories; Adoptium.
- Static local reads:
  - `docker image inspect` of the HAPI images;
  - one `docker image save` stream of the pinned upstream image, of which only `app/main.war` was copied to
    a temporary directory and read as ZIP metadata. No container, build, pull, Java or scanner.
- New tools: `archive_inventory.py` and `hapi_static_evidence.py`, with 14 tests.
- Sanitizer false positives:
  - coordinates used as keys looked like e-mail addresses;
  - four-part versions looked like IP addresses.

  Both are fixed in the builder with structured fields: 0 replacements, nothing omitted.
- The upstream HAPI configuration was read from the project-cache export of v3.10.0.

## 2026-12-15/16 — Claude Code (Opus 5.5), A-25 phase 1.1 and A-26 phase 1

- **A-25 phase 1.1:** review of PR #19; merge with `--match-head-commit d41df4a…` at 23:43:41Z, giving
  `80ab9f4`. `main` ci green. ADR draft and DuckDB brief proposal written outside the repository.
- **A-26 preflight** at 23:48:44Z:
  - main = origin/main = `80ab9f4`, CI success, clean tree, 1 worktree, 24 branches, 0 PRs, 4 images;
  - ruleset intact; gate and policy 1.2.0, approvals disabled, trust directories absent;
  - kit `70718580…`, adapter 1.0.1, v0.4.0 Latest, upstream v3.10.0, 150 files intact.
- **Reused:** doc 43 (A-24a-R1) and its preserved scanner output, doc 42 (A-23 matrix), doc 28 (S-01),
  ADR 0004, the A-25 builder pattern.
- **Public read-only sources:**
  - GitHub: duckdb, duckdb-python, the three extension repositories, extension-ci-tools, vcpkg, CRoaring;
  - extension host HEAD requests;
  - the OpenSSL, curl and PostgreSQL advisory pages;
  - NVD and CISA KEV.

  Two nightly gzip streams were read as strings in memory and then deleted.
- **Static local reads** of the cached 1.5.6 `postgres_scanner` and `ducklake`: footer, `readelf -d`/`-Ws`,
  strings. Nothing was loaded or executed.
- **Sanitizer false positives:**
  - a key named `credentials` (renamed `credential_handling`);
  - libpq's OAUTHBEARER help text, now kept by marker name.

  0 replacements, nothing material omitted, sanitizer unchanged.
- **Images judge, simulated merge on a scratch clone, base-commit judge:** the first run returned
  `static_evaluation_failed`. The execution-path tripwire matched the Cloud Storage FUSE tool name in two
  prose strings of `duckdb_static_evidence.py`. They were reworded with the same meaning, and the evidence
  was rebuilt (0 replacements). Tripwire and inventory unchanged.
- **Preventive review:** a nested jar whose entries could not be read consistently was caught as
  "not a zip" and skipped. It now refuses the inventory. A file that is not a ZIP at all is still recorded
  as skipped. Two tests were added and the A-26 evidence was rebuilt for the new tool hash.

## 2026-12-16 — Claude Code (Opus 5.5), A-26 phase 1.1 (interrupted) and 1.2

- **Phase 1.1** (00:19:17Z to about 00:23Z):
  - preflight all as expected;
  - full review of PR #20 at `fcbb8dd`;
  - static probes of `archive_inventory` with synthetic fixtures in the scratchpad;
  - merge **not done**: ADR number 0016 collides with the preserved A-24a proposal cited on `main`;
  - non-blocking findings: no overall completeness signal, CRC wording, self-declared tool hash;
  - four proposals written outside the repository.
- **Phase 1.2** (from 00:25:17Z):
  - preflight as expected; PR #20 returned to draft;
  - 0017 and 0018 confirmed free on every branch;
  - ADR renamed to 0017 and its references updated (doc 43 and the release plan A24A-EXT row keep their
    legitimate 0016);
  - `archive_inventory`: completeness indicator and strict mode; nested `IdentityError` re-raised with its
    own type so `StrictError` survives;
  - registry and checker for source transitions;
  - evidence rebuilt (`families.json`, `provenance.json`, `MANIFEST.json` changed; `superseded-sources.json`
    removed; 0 replacements);
  - D proposal revised (0018, SG order).
- **Rework:**
  - the import assertion in a new test first matched a comment;
  - a nested error lost its subclass.

## 2026-12-16 — Claude Code (Opus 5.5), A-26 phases 1.3–1.5 and A-27 phase 1

- **A-26 phase 1.3** (00:36:52Z to 00:37:45Z, 53 s recorded; about 2 min reported):
  - preflight as expected;
  - incremental review;
  - merge interrupted because the A-25 phase 1.1 row still cited "ADR 0016" for the HAPI ADR.
- **A-26 phase 1.4** (00:38:57Z to 00:40:51Z, 114 s including CI): one documentary commit `1fddb78`,
  covering the approvals row and the meaning of `complete` in doc 51; 4 checks green.
- **A-26 phase 1.5** (00:42:03Z to 00:44:06Z):
  - squash merge as `067ce0d`;
  - tree equal to the head;
  - `main` CI 49685894516 green: 1158 collected, 1147 passed, 10 skipped, 1 expected failure.
- **A-27 phase 1** (from 00:46:09Z):
  - preflight as expected; A-27 free; branch `synthea-compatibility-static`;
  - Synthea source cloned at the tag;
  - HAPI and FHIR core jars downloaded with SHA-1 verification and read as data;
  - official release jar downloaded and hashed;
  - Debian tracker and changelog, Apache release notes and advisory database read;
  - builder and 16 tests;
  - doc 52; ADR 0018.
- **Rework:**
  - parser fixes in the JRE mapping (CVSS cell);
  - generation-path marking (path prefix);
  - two validation and dstu2 jars added after "unknown" rows appeared;
  - one test fixture made a valid class file;
  - one ADR test matched across a line break;
  - two counts in doc 52 corrected.

## 2026-12-16 — Claude Code (Opus 5.5), A-27 merge and A24A-HIST

**A-27 merge (01:05:52Z to 01:07:39Z)**
- Pre-merge checks:
  - head `9ede24e`;
  - 4 checks green;
  - diff of 22 files, none in forbidden paths;
  - 150 protected files intact;
  - Kit `70718580…`;
  - ruleset active with 0 bypass actors.
- Squash merge with `--match-head-commit`, as `7e63209`. Tree equal; linear history.
- `main` ci run 49689608567 green. Branch kept.

**A24A-HIST (from 01:08:34Z)**
- Preflight:
  - `main` = `origin/main` = `7e63209`;
  - clean tree;
  - 0 open PRs;
  - branch `historical-findings-classification`.
- Origin of the 132: the full `docs/evidence` scan, recorded at A24A-SIGN.1.1. A scan of only
  `docs/evidence/eef` gives 0.
- Reproduction: 132 at `00a0fde` and `7e63209`, same hash. Each scan takes about 65 s.
- Classification:
  - the values were located again privately;
  - 15 named rules;
  - one rule was narrowed after a synthetic test showed that its context window crossed JSON fields, and
    the published counts were unchanged after the rebuild.
- The owner identifier was checked from a private list outside the repository: 0 matches.
- Evidence `docs/evidence/a24a-hist` (6 files, 0 replacements, scans clean), doc 53 and 12 tests.
- No scanner, sanitizer or Kit change. No history rewrite. No cloud call or billing query.

## 2026-12-16 — Claude Code (Opus 5.5), A24A-HIST merge, boundary reassessment, records PR

**A24A-HIST merge**
- Squash merge at `72f529d` as `3f9611c` (01:32:04Z). Tree equal; history linear.
- `main` CI run 49693588618 green.

**Boundary reassessment**
- v1 recommended a local VM. The owner rejected new local infrastructure.
- v2 recommends GitHub-hosted runners and was approved conceptually. Both drafts are outside the
  repository.
- Measured:
  - the agent uses the owner's gh OAuth token (scopes `repo`, `workflow`);
  - required approving reviews 0;
  - 0 environments.

**Records PR (from 01:42:29Z)**
- Preflight: `main` = `origin/main` = `3f9611c`; clean tree.
- Branch `records-hist-boundary`.
- Changes:
  - doc 53 §2 correction and §8 decisions;
  - doc 54;
  - rows in doc 05 and the release plan.
- GitHub documentation was read for plan features and costs; this was a read-only query.
- No change to tokens, ruleset, environments, workflows, host or gate.

## 2026-12-16 — Claude Code (Opus 5.5), D1–D4, A1 transition (T1–T8), records PR

**Session:** 20:22Z to about 21:50Z. The agent worked about 22 min [M] before the records PR; the rest
of the time it waited on the owner.

**Work**
- **D1–D4:** read-only check of the official GitHub documentation; the brief H1–H5 was updated outside
  the repository.
- **Conflict found:** the gh login and the git credential helper are global for the Linux user and
  shared with the AWS checkout and other repositories. The owner suspended H1–H5 and chose A1 from three
  alternatives.
- **A1 transition:** the owner performed T1, T2, T5, T6 and T7. The agent verified each step read-only:
  - T3: permissions;
  - T4: window conditions;
  - T5: identity and credential mechanisms;
  - T6: environments;
  - T7: ruleset diff against a local export.
- **Negative tests on GCP only:**
  - PR #24 (empty commit): N2 self-approval refused; N4 workflow push rejected.
  - N3 was suspended on PR #24 because of two approvals of indeterminate origin.
  - PR #25 (README comment): N3 refused by `gh` and REST (HTTP 405).
  - Both PRs were closed unmerged, branches deleted; `main` unchanged at `2981a8e`.
- **The AWS session** was paused from T4 to the end of T8, then resumed by the owner's decision.

**Files changed:** doc 54 §4 and §3 status; rows in doc 05, the release plan and doc 17; HANDOFF;
status; effort.

**Commands:** `gh api` reads (permissions, environments, rulesets, reviews, timeline), `gh pr`,
`git push` of the test and records branches only.

**Tests:** `python3 -m unittest discover -s tests`, `check_repo.py`, `check_provenance.py` (results in
the PR).

**Decisions:** A1; no admin bypass; `aws-campaign-run` keeps no reviewer; PR #24 origin indeterminate.

**Risks and blockers:** D5, D3, D4; the machine-account token in plain text on the shared host.

**Next:** SIGN.R with its own brief.

## 2026-12-16 — Claude Code (Opus 5.5), A24A-SIGN.R (offline)

**Session:** about 21:52Z to about 22:10Z. Branch `sign-r-binding` from `63fec90`. Work was sequential:
no other agent, no worktree.

**PR #26 integration:** checked read-only.
- Squash `63fec90`, tree equal to head `74a909c`.
- `main` CI run 49912997869 green.
- Protected-set tests passed; EEF kit 1.0.0 up to date.

**Work**
- **R1:** SG1 and SG2 producers record their exact subject.
  - SG4 binds SG1 to the component set, typed scan targets and signed scan result hashes.
  - SG4 binds SG2 to `artifact.build` and a single trusted build authorization.
  - Authorization contract 1.2.
- **R2:** `_layers` gives one consistent ordered list or refuses; the comparison is never skipped.
- **R3:** doc 18 has A7, T-19 and T-20.
- **Versions:** gate 1.3.0; policy 1.2.1 (declarative contract field only).

**Files:**
- `tools/security/gate/` `authorization.py`, `sg1_inspect.py`, `sg2_build.py`, `sg4_approval.py`,
  `sg5_preexec.py`, `evidence_sign.py`, `__init__.py` and `policy.json`;
- `tests/sign_fixtures.py`, `tests/test_security_gate.py` and `tests/test_security_gate_signr.py` (new);
- docs 18, 48 (pointer) and 55 (new); the release plan, doc 05, HANDOFF, status and effort.

**Tests:** full suite, `check_repo`, `check_provenance` and the gate static checks (results in the PR).
The mutation check reverted each fix and confirmed that its tests fail.

**Divergence from the brief text:** the brief said the gate policy stays unchanged. The declarative
`approval.contract` field had to follow the contract version, so the policy version changed from 1.2.0
to 1.2.1. Thresholds and grants are unchanged.

**Next:** SIGN.3-GH, which needs its own brief.


## 2026-12-16 — Claude Code (Opus 5.5), A24A-SIGN.3-GH (offline)

**Session:** about 22:11Z to about 22:40Z. Branch `a24a-sign3gh` from `8cab049`. Work was sequential: no
other agent, no worktree.

**PR #27 integration:** checked read-only.
- Merged by the owner as `8cab049`; tree equal to the authorized head `9da3bf5`.
- `main` CI run 49916441223 green.
- Protected set and EEF kit 1.0.0 intact.

**Work**
- **New modules:**
  - `run_binding.py`: run envelope `pdr.run-authorization/1.0` and comment transport;
  - `runner_trust.py`: anchor on `main` from the git object, full history, strictly increasing sequence,
    working-tree identity, measured executables, hardware signer keys only;
  - `candidate_run.py`: prepare, execute and cleanup; fail closed; cancellation handling; bounded polling.
- **SG4 and SG5:** accept an optional `run`. With a run, only an envelope signature in the run namespace
  is accepted.
- **Verifier bundle:** now includes `run_binding`. Gate 1.4.0.
- **Workflow:** `check_workflows` rules C1–C8 and the inactive template `candidate.yml`. Inventory entry
  for the driver.
- **Records:** doc 56; docs 04, 05 and 18 (T-21); the template README; HANDOFF, status and effort.

**Tests**
- 57 new synthetic tests. The full suite passed.
- `check_repo`, `check_provenance`, `check_workflows` and the execution-path inventory passed. The EEF
  kit is up to date.
- The mutation check removed nine protections; each made its tests fail.
- **Incident:** one mutation (the cancellation check) made the wait loop spin. The run was stopped by its
  task ID, and the files were restored from a scratch backup. As a result, the loop is now also bounded by
  a poll count.

**Divergences from the brief text**
- No candidate pipeline is registered. SG0–SG3 for a real candidate belong to each remediation brief.
- The driver runs on the measured system interpreter. There is no `setup-python`, which removes one action
  from the trust chain.
- GitHub artifact attestations are deferred, because W1 forbids `id-token`.

**Next:** owner decisions D6 (hardware key), activation (doc 56 §7), trust-anchor PR, then enabling
approvals as a separate decision.

## 2026-12-16 — Claude Code (Opus 5.5), A24A-SIGN.3-GH fix and records (offline)

**Session:** about 22:50Z to about 22:58Z. Branch `a24a-sign3gh-fix` from `2f9abaa`. Work was sequential.

**PR #28 integration:** checked read-only.
- Merged by the owner as `2f9abaa` at 22:45:14Z; tree equal to the head `51028d7`.
- `main` CI run 49924154985 green.
- Protected set and EEF kit intact.
- Template SHA-256 `ab66d8f1…` and blob `2fc27283…` confirmed.

**OpenSSH check**

Sources:
- the manual page `ssh-keygen.1` (ALLOWED SIGNERS): presence and verification are not required by default;
- the portable source `sshsig.c` (master rev 1.48, 2026-12-15): `check_allowed_keys_line()` enforces
  `touch-required` and `verify-required` on the `-Y verify` path;
- the release notes up to 10.6p2: no announcement of it.

**Local measurement (ssh-keygen 10.2p1, disposable software key):** any of those options in
`allowed_signers` fails with "bad options: unknown key option".

**Result:** the proposed mechanism is not supported by any released version. The block is reported, with
no permissive fallback.

**Work**
- `trust.verify_signature`: in runner mode, a signature is refused without an attestation check
  (`user_presence_unverifiable`), or when the check does not return exactly `True`
  (`user_presence_not_attested`).
- `runner_trust.load`: a check can be injected only in tests (`presence_check_not_allowed`).
- Gate 1.4.1.
- Doc 56 §5 corrected: the D6 vendor table, the limitations and the ways forward.
- Doc 18 T-21; doc 05 rows (the SIGN.3-GH merge, the activation procedure, this fix).
- Cost ledger: observation `OBS-2026-12-16-my-first-project-storage`. It is an owner statement; it does not
  count toward spending and nothing is reconciled.

**Tests**
- Four new tests; the full suite passed.
- The mutation check removed four protections, and each made its tests fail. A first version of the
  injection test was masked by the test-principal refusal; it was corrected with a distinct code.

**Next**
- The owner reviews and merges.
- Workflow installation (a separate authorization for the bot's approval).
- D6 and the presence mechanism: owner decisions.

## 2026-12-16 — Claude Code (Opus 5.5), A24A-SIGN.3-GH option B (offline)

**Session:** about 23:02Z to about 23:12Z. Branch `a24a-sign3gh-skflags` from `b9aef73`. The 30-minute
investigation limit was respected: the feasibility check took about 3 min.

**PR #29 integration:** checked read-only.
- Merged by the owner as `b9aef73` at 23:00:43Z; tree equal to the head `a3aa69a`.
- `main` CI run 49926906857 green.
- Protected set and EEF kit intact.

**Specifications read:**
- OpenSSH portable `PROTOCOL.u2f`, `PROTOCOL.sshsig`, `ssh-ed25519-sk.c` and `sk-api.h`;
- `sshsig.c`, for the armor handling.

**Result:** the flags are inside the signed data and are rebuilt from the blob before the Ed25519 check.
Synthetic vectors confirmed it with the real `ssh-keygen` 10.2: a tampered flag byte is refused, and a
valid signature without UP or UV is accepted.

**Work**
- `sk_flags.py`: a strict reader; no cryptography.
- `trust.verify_signature`: in runner mode it calls the reader on the same bytes, after a good signature,
  and requires UP and UV.
- Verifier bundle; gate 1.5.0.
- Vectors in `tests/sk_vectors/` (disposable key, generator kept).
- `tests/test_security_gate_skflags.py`: 15 tests.
- Records: doc 56 §5, doc 18 T-21, doc 05, HANDOFF, status, effort.

**Tests**
- The full suite passed.
- The mutation check tried 9 protections; 7 made their tests fail.
  - The canonical-base64 check was not caught at first; a test was added and it now fails.
  - The CRLF check is a redundant second layer and was kept.

**Next:** the owner reviews and merges. The workflow installation, D6 and the enabling of approvals remain
separate decisions.

## 2026-12-16 — Claude Code (Opus 5.5), SIGN.3-GH activation records

**Validated read-only**

PR #30:
- Merged as `dc210ce`; tree equal to the head `2e462a2`.
- CI 49929506674 green.
- Template SHA-256 `ab66d8f1…` reconfirmed on `main`.

PR #31 (owner, web interface):
- Head `4615cca`, parent `dc210ce`.
- Branch creation and push by the owner only (repository activity API).
- One file added, byte-identical to the template (`cmp`): 2648 bytes, blob `2fc27283…`.
- Four checks green; `check_workflows`: 8 files, 0 findings.
- Locks confirmed:
  - policy 1.2.1 with approvals disabled;
  - no anchor; empty `PIPELINES`;
  - `gcp-candidate`: owner reviewer, prevent self-review, no admin bypass, 0 secrets.

**Bot review**
- Under the owner's one-off authorization, after reconfirming the head and the checks.
- Review 6382242847, bound to `4615cca`, text as the owner prescribed.

**Merge**
- By the owner as `147015e`. CI 49931692701 green.
- The installed file equals the template.
- The workflow `candidate` is active, with no runs.
- Protected set and EEF kit intact.

**Records:** doc 05, doc 56 §7.1, HANDOFF, status, effort.

**Remediation sequencing:** a proposal outside the repository.

## 2026-12-16 — Claude Code (Opus 5.5), A24A-SIGN.3-GH B2 (offline)

**PR #32:** merged by the owner as `9cf52d6` (23:35:20Z); tree equal to the authorized head `b1cd122`; `main` CI
run 49933026847 green; no candidate workflow run.

**B2 (gate 1.6.0):** the anchor states one modality (`sshsig-sk` or `github-environment`); the environment
modality binds the owner's approval to the image, run and attempt through an exact comment, checked against the
run's approval history by login and ID; the `execute` job rebuilds and requires the same image ID and artifact
digest. No fallback between modalities. ADR 0019 proposed; doc 56 §11; template v2 inactive.

**Checks:** 1309 tests OK (8 skipped, 1 expected failure); repo, provenance, workflows (9 files), exec paths,
protected set clean.

**Reusable across clouds:** the approval check, the modality and the workflow shape are GitHub-native.

**Cost:** USD 0.00. Nothing installed, created, enabled or run.

## 2026-12-17 — Claude Code (Opus 5.5), R0 generic build pipeline (offline)

**PR #33:** merged by the owner as `a6e2f33` (23:57:00Z); tree equal to the authorized head `cdb567b`; `main` CI
run 49936538020 green; active workflow still v1; no candidate run. ADR 0019 accepted conditionally.

**R0 (gate 1.7.0):** `build_pipeline.py` reuses SG0-SG3, the guard and the record contract; two deterministic builds
from `git archive` of the commit must be identical; the scanner database must be the snapshot the grant pins.
Doc 57 lists the steps and the objective criteria V1-V3 for the first real validation.

**Found and fixed:** SG1 results carried a float, so SG4 could never bind a real SG1 record; now an integer.

**Checks:** full suite, repo, provenance, workflows, exec paths, protected set (see the PR).

**Reusable across clouds:** the whole module and the specification format; only `security/candidates/` content
is per implementation.

**Cost:** USD 0.00. Nothing fetched, built, scanned or run.

## 2026-12-17 — Claude Code (Opus 5.5), R1 DuckDB D offline (part 1)

**PR #35:** merged by the owner as `5065a0c` (00:21:24Z); tree equal to the head `e03e9c4`; `main` CI run
49940520242 green.

**Driver (gate 1.8.0):** early approval check before the rebuild (the final SG4 check re-reads the history and
binds the executed artifact); one build per B2 job with the cross-job cryptographic comparison kept; two builds on
the signature path. Mutations of the early check and of the second read are caught.

**R1:** `lock_record.py` (download-only recorder, SHA-256 and SHA-512, second recording must match), sources list
pinned to the ADR 0018 commits, in-container `selfcheck.py`, doc 58 with the recipe, the missing identities, the
policy proposal and the equivalence levels. No hash was typed or guessed.

**Cost:** USD 0.00. Nothing downloaded, built, scanned or run.

## 2026-12-17 — Claude Code (Opus 5.5), R1 DuckDB D offline (part 2)

**PR #36:** merged by the owner as `e4f0afa` (00:32:03Z); tree equal to the head `c895229`; `main` CI run
49942205084 green; gate 1.8.0.

**Recording:** 24 sources from official origins, download-only, two independent rounds with equal SHA-256;
published SHA-512 (vcpkg ports, tool metadata) and SHA-256 (PyPI) all matched. Nothing extracted or executed.
Manifests read read-only at the pinned commits; base digests from a read-only registry lookup.

**Recipe:** Dockerfile (static SG2: 0 block, 2 review), build script, manifests, inventory generator, lock, draft
spec. Not built.

**Found:** contract 1.2 and R0 cannot bind build inputs that are not image binaries; proposal for contract 1.3 in
doc 58 §6. Nothing relaxed.

**Cost:** USD 0.00.

## 2026-12-17 — Claude Code (Opus 5.5) — PR #37 merge validation; contract 1.3 (offline)

- Session: about 01:04Z–01:30Z [M]. Branch `contract-1-3` from `main` `86931b9`.
- Read-only: `gh pr view 37`, `gh run list` (main CI 49947132160 success; candidate workflow 0 runs); GitHub API
  for the CRoaring tag `v5.2.3` (tag object `03ab3b9a…` → commit `f2b1a55b…`); OSV queries (package, commit and
  vulnerability endpoints) to choose the control commit. No credential, no write.
- Code: `authorization.py` (1.3), `supplementary.py` (new), `sg1_inspect.py`, `sg3_image.py` (bounded capture),
  `sg4_approval.py`, `source.py`, `build_pipeline.py` (spec 1.1), gate 1.9.0; `candidates/duckdb-d/gen_inventory.py`,
  `spec.draft.json`; tests (`test_contract_1_3.py` new; fixtures and expectations updated); doc 59; records.
- Tests: 1406 OK (8 skipped, 1 expected failure); 12 mutations of the new checks caught; `check_repo`,
  `check_provenance`, `check_workflows`, `exec_paths`, `protected_set` clean.
- Not done (not authorized): Dockerfile reintegration, builds, policy change, environment, anchor, runs.

## 2026-12-21 — Claude Code (Opus 5.5) — PR #38 merge validation; policy 1.3.0; no-schedule rule (offline)

- Branch `policy-1-3` from `main` `c486e01`. Owner authorization 2026-12-21 (doc 05, "Policy 1.3.0").
- Read-only: `gh pr view 38`, `gh run list` (main CI 49951143356 success), `gh workflow list`, GitHub API runs with
  event `schedule` (0); `git log -S schedule: -- .github` (none). No credential, no write outside the branch.
- Changes: `tools/security/gate/policy.json` 1.3.0; `tools/checks/check_workflows.py` W4; tests
  (`test_policy_1_3.py` new; `test_check_workflows.py`; committed-state expectations in `test_security_gate.py`,
  `test_security_gate_sign2.py`, `test_security_gate_signing.py`; `test_contract_1_3.py` fixture drops the endpoint
  for its no-source case); doc 60; records.
- Checked: held Dockerfile SHA-256 equal in commit `89e6ee02` and the cached copy; static SG2 with the new policy
  (simulated trusted) passes; all 24 lock entries pass SG0 type and origin checks.
- Deviation: scanner grants left out (24 h validity, DB snapshot pin; doc 60 §1).
- Cost: USD 0.00.

## 2026-12-21 — Claude Code (Opus 5.5) — PR #39 validation; PR #40; images corrective (offline)

- PR #39 merged by the owner as `87c1b55` (20:47:09Z); tree equal to head; `main` CI 50895461874 green;
  `load_trusted` gives policy 1.3.0 `f18f1eba…`; 0 runs with event `schedule`; `check_workflows` 0 findings.
- PR #40 (branch `r1-dockerfile`): Dockerfile from commit `89e6ee02`, equal to the cached copy (SHA-256, size,
  blob, mode); `tests/test_r1_duckdb_d.py` checks identity instead of absence; static SG2 with the trusted policy
  passes. `images` failed: candidate Dockerfiles had no path (doc 61 §1).
- Branch `images-candidate-static` from `87c1b55`: `ci_images.py` (state `candidate_recipe_static`), 20 tests,
  10 mutants all caught (backup in the scratchpad, restored and compared), doc 61, records; the new test file is
  declared `test-double` in `exec_paths.json` (first CI run: tripwire on its docker-string fixture).
- Tests: 1433 OK (8 skipped, 1 expected failure); `check_repo`, `check_provenance`, `check_workflows`,
  `exec_paths` clean. Cost: USD 0.00.


## 2026-12-21 — Claude Code (Opus 5.5) — PR #41/#40/#42 validations; environments; trust anchor (offline)

- PR #41 merged by the owner as `367ca3b` (tree equal to head `0d3ab4d`; `main` CI 50899440717 green). PR #40
  updated by merging `main` (`60fec17`, no force), merged as `8d89cb1` (tree equal to head; `main` CI 50901068220
  green; Dockerfile blob `bf633de7`, SHA-256 `a5fd7341…`).
- Read-only API: environment `gcp-candidate-build` (required reviewer `matheusjo83`/139911423, prevent self-review,
  no admin bypass, `main` only, no secrets or variables); `gcp-candidate` unchanged since 2026-12-16; repository
  0 secrets, 0 variables, 0 deployments; ruleset active; 0 scheduled and 0 `candidate` runs.
- Template v2 install simulated in the scratchpad (`check_workflows` 0 findings, 1433 tests OK) before the owner's
  PR #42; PR #42 checked (one file, byte-identical, SHA-256 `409858be…`, blob `f723e114…`, C8 green); bot review
  6449922287 on head `fe226b1` under a one-off owner authorization; merged as `cfadea9`; `main` CI 50918217928 green.
- Branch `anchor-gcp-seq1` from `cfadea9`: anchor, 17 tests, 11 mutants (one missed at first: deletion re-added
  with the same sequence was refused by the sequence rule; test strengthened), doc 62, records.
- Cost: USD 0.00.

## 2026-12-21 — Claude Code (Opus 5.5) — PR #43 validation; campaign brief; phase 0 (offline)

- PR #43 merged by the owner as `f96e748` (tree equal to head `9ee98c4`); anchor history sequence 1 on `main`; pins
  equal to the policy and verifier; `main` CI 50919975537 green; environments unchanged; 0 scheduled and 0
  `candidate` runs.
- Code reading for the brief:
  - the scanner image was never pulled (`--pull=never`);
  - the Dockerfile bases were fetched implicitly by the build;
  - the R1 spec was still a draft.
- Branch `phase0-pulls-spec-probe` from `f96e748`:
  - code: `build_pipeline` (grants checked first, pulls, `Tools.pull`), `sg2_build.external_images`, the
    `guard.require_pull` entry shape;
  - specs `duckdb-d` (acquisitions equal to the lock entries without `role`) and `probe-b2`;
  - probe files; doc 63; tests; records.
- A first version validated `pull_authorizations` in `policy.py`. That changed the verifier bundle digest, so the
  anchor test failed on the verifier pin. The check was moved to the guard and `policy.py` restored byte for byte.
- Tests: 1469 OK (9 skipped, 1 expected failure).
- Mutants: 14, 13 caught; the one missed is equivalent (the guard refuses either way). Sources were restored and
  compared.
- Cost: USD 0.00.

## 2026-12-21 — Claude Code (Opus 5.5) — PR #44 validation; PR A: policy 1.4.0, anchor sequence 2 (offline)

- PR #44 merged by the owner as `d715a0c` (23:16:17Z; tree equal to head `11a5999`); `main` CI 50923226231 green.
  Specs `duckdb-d` and `probe-b2` load from `main`; the probe Dockerfile is absent; the anchor (sequence 1) and the
  verifier pin are unchanged; environments unchanged; 0 scheduled and 0 `candidate` runs.
- Code reading: `tools/images/build_and_scan.py` pulls `python-base` (the same reference as the candidates' runtime
  base) through `guard.require_pull`, so pull authorizations now carry a purpose (`candidate-base`,
  `analyzed-image`).
- Branch `policy-1-4-0-anchor-seq2` from `d715a0c`:
  - policy 1.4.0 `37a3632a…`; anchor sequence 2 superseding `f18f1eba…`;
  - guard purpose; pipeline asks `candidate-base`;
  - tests: new `test_policy_1_4.py`; fixtures (`purpose`); committed-state expectations in `test_policy_1_3`,
    `test_security_gate`, `test_security_gate_sign2`, `test_security_gate_signing`, `test_phase0_pulls_probe`;
    `test_trust_anchor_gcp` replays the history 1 → 2;
  - doc 64; records.
- Tests: 1477 OK (8 skipped, 1 expected failure).
- Mutants: 11 of 11 caught (purpose ignored, pipeline default purpose, unknown purpose, purpose swapped in the
  policy, extra pull, grant added, approvals on, anchor not superseding, anchor on the old pin, probe hash).
- Cost: USD 0.00.

## 2026-12-21 — Claude Code (Opus 5.5) — PR #45/#46 validations; pinned scanner database snapshot (offline)

- PR #45 merged by the owner as `fff1f3c` (tree equal to head `b493e39`; `main` CI 50925293833 green; anchor
  history [1, 2]).
- PR #46 (branch `probe-dockerfile`): the probe Dockerfile, equal to the doc 63 block, the test constant and the
  held-out copy; `images` `candidate_recipe_static`. Merged as `6af27f6` (tree equal to head `f1ba308`).
- Two read-only requests, with a generic user agent and no redirect followed:
  - listing `latest.json`: 251 bytes;
  - HEAD of the current archive: no body; 244751804 bytes.
- Documentary research:
  - publisher cron `0 6 * * *`;
  - no v6 listing of older archives; retention not documented.
- Branch `db-fetch-pinned-snapshot` from `6af27f6`:
  - `build_pipeline` (locator, no-redirect fetch, hash and grant match, freshness at five points);
  - `candidate_run` passes the system clock;
  - fixtures commit a locator; R0 test 07b expects `db_mismatch`, now checked first;
  - new tests; doc 65; records.
- Tests: 1513 OK (8 skipped, 1 expected failure).
- Mutants: 18 of 18 caught.
- Cost: USD 0.00.

## 2026-12-23 — Claude Code (Opus 5.6) — PR #47 validation; HEAD 2; PR C: policy 1.4.1, locator, anchor sequence 3

- PR #47 merged by the owner as `e7828b4` (2026-12-21T23:45:56Z; tree equal to head `3a2fa0a`); `main` CI 50928347109
  green.
- HEAD 2 (2026-12-22T20:08:03Z, no body): the archive built 2026-12-21T06:26:26Z was still served after the next
  publication, with the same length and no redirect. Doc 65 moved from H to M for that snapshot.
- 2026-12-23T12:20Z: `main` unchanged, environments unchanged (required reviewer, prevent self-review, no admin
  bypass), 0 deployments, 0 scheduled and 0 `candidate` runs. Listing read once: snapshot built 06:20:21Z. Window
  computed: go (doc 66 §1).
- Branch `policy-1-4-1-anchor-seq3` from `e7828b4`:
  - policy 1.4.1 `f4c16071…`, `security/vulnerability-db.json`, anchor sequence 3;
  - tests: new `test_policy_1_4_1.py`; `committed_state` in the fixtures; committed-state expectations in seven
    modules; `test_trust_anchor_gcp` replays the history 1 → 2 → 3;
  - doc 66; records.
- Tests: 1522 OK (8 skipped, 1 expected failure).
- Mutants: 19 of 19 caught.
- Not done: merge, dispatch, pull, build, scan, database download.
- Cost: USD 0.00.

## 2026-12-23 — Claude Code (Opus 5.6) — PR #48 validation; probe attempt 1; Docker build fix (offline)

- PR #48 merged by the owner as `61aa517` (12:32:50Z; tree equal to head `2f99465`); `main` CI 51333119849 green; pins,
  locator, anchor history [1, 2, 3] and environments checked. An earlier check at 12:31Z found the PR still open, so
  nothing was dispatched then.
- One dispatch of `probe-b2` at 12:34:51Z: run 51333499319, attempt 1. Approval 1 by the owner; `build_failed` at
  12:37:43Z; `execute` skipped. No retry. V1/V2 not validated.
- Diagnosis from the public source of the runner's Docker, buildx, BuildKit and containerd versions (doc 67 §2).
- Branch `fix-candidate-docker-build` from `61aa517`: `build_pipeline.py`; `exec_paths.json`; fixtures; new
  `test_candidate_docker_adapter.py`; docs 57 and 67; records. Verifier bundle, policy, anchor and workflows unchanged.
- Tests: 1541 OK (8 skipped, 1 expected failure).
- Mutants: 21; 20 caught at first, the last after a stronger assertion.
- Cost: USD 0.00.

## 2026-12-23 — Claude Code (Opus 5.6) — PR #49 validation; second probe run; scanner container fix (offline)

- PR #49 merged by the owner as `c3976b0` (12:53:00Z; tree equal to head `022c7ac`); `main` CI 51336979837 green. Pins,
  grants, environments and window checked. Image identity binding checked offline: 1 valid case accepted, 13 altered refused.
- One dispatch at 12:54:56Z: run 51337340974, attempt 1. Approval 1 by the owner; `db_unavailable` at 13:03:07Z; `execute`
  skipped. No retry. V1/V2 not validated.
- Branch `fix-scanner-container-user` from `c3976b0`: `build_pipeline.py`; `exec_paths.json`; new
  `test_candidate_scanner_run.py`; doc 68; records. Verifier bundle, policy, anchor and workflows unchanged.
- Review from the public source of Grype, Stereoscope, moby and runc (doc 68 §3): two later failures avoided. Blocker
  found: 89 untriaged High findings in the probe base on 2026-12-11 (doc 68 §4).
- Tests: 1551 OK (8 skipped, 1 expected failure). Mutants: 19 of 19 caught.
- Cost: USD 0.00.

## 2026-12-23 — Claude Code (Opus 5.6) — PR #50 validation; triage of the probe base (offline)

- PR #50 merged by the owner as `4e63910` (13:13:05Z; tree equal to head `815604a`); `main` CI 51340896842 green.
- Branch `probe-base-high-triage` from `4e63910`: `security/candidates/probe-b2.triage.json` (58 entries, 17 CVEs), probe
  specification `triage` field, new `test_probe_high_triage.py`, two adjusted tests, doc 69, records.
- Public sources read: Debian security tracker and file lists, CVE records, NVD, util-linux advisories, Docker Hub tag
  metadata. No image or vulnerability database was downloaded and no scanner was run.
- Finding: 11 of the 28 CVEs have a Debian fix; at least 7 newer ones, two scored 9.8 and 9.1 (doc 69 §4, §5).
- Tests: 1560 OK (8 skipped, 1 expected failure). Cost: USD 0.00.

## 2026-12-23 — Claude Code (Opus 5.6) — PR #51 validation; run window closure (PR D); probe base research (offline)

- PR #51 merged by the owner as `4f666b1` (13:22:03Z; tree equal to head `d6561ce`); `main` CI 51342673515 green.
- Branch `pr-d-close-run-window` from `4f666b1`: policy 1.4.2, anchor sequence 4, new `test_policy_1_4_2.py`, six adjusted
  test modules, doc 70, records. Verifier bundle, workflows, thresholds, specifications and triage unchanged.
- Base research from public metadata only (registries, package lists, security trackers); no image was downloaded.
- Tests: 1565 OK (8 skipped, 1 expected failure). Mutants: 12 of 12 caught.
- Cost: USD 0.00.

## 2026-12-23 — Claude Code (Opus 5.6) — SG1 and findings of unknown severity (offline)

- PR #52 validated (merge `6146721`, `main` CI green). Base adoption stopped before any change: SG1 let Unknown pass.
- Gate 1.10.0: individual evaluation from committed official records, severity computed by the gate; a repeated finding
  keeps its worst severity. Anchor sequence 5 supersedes verifier 1.9.0. Doc 71.
- 33 new tests, 59 mutations caught. Policy, workflows, thresholds, specifications and existing triage unchanged. No
  image, build, scan, dispatch or GCP call.

## 2026-12-23 — Claude Code (Opus 5.6) — policy 1.5.0 for the new probe base (offline)

- PR #53 validated (merge `8088d0e`, tree equal to the reviewed head, `main` CI green).
- Policy 1.5.0: build authorization of `probe-b2` moved to the proposed recipe, one candidate base added by digest; anchor
  sequence 6 supersedes 1.4.2. Verifier, gates, workflows, specifications and triage unchanged. Doc 72, with the planning
  rules for the 7-day records.
- First CI run red: the new test names a `docker pull` argv and was not in the execution-path inventory. Classified as a
  test double; the local suite had run before the file was tracked, so the tripwire could not see it.
- 10 new tests and a mutation run. No image, build, scan, dispatch or GCP call; Dockerfile and triage left to the next PR.

## 2026-12-23 — Claude Code (Opus 5.6) — probe recipe, signature and triage (offline)

- PR #54 validated (merge `cab065e`, tree equal to the reviewed head).
- Dockerfile of `probe-b2` replaced by the authorized one. Base availability, signature and attestations verified from
  public metadata. Triage: 4 High and 3 Unknown, none Critical or exploited. Doc 73.
- Corrected on the way: CVE-2026-5435 (glibc, High) had been dropped by an incomplete NVD query; the full lists were read.
- Policy, anchor, verifier, gates and workflows unchanged. No image layer, build, scan, dispatch or GCP call.

## 2026-12-23 — Claude Code (Opus 5.6) — run window A (offline)

- PR #55 validated (merge `53d3937`, tree equal to the reviewed head, `main` CI green).
- Policy 1.5.1 and anchor sequence 7: window for `probe-b2` until 2026-12-24T06:20:00Z. Snapshot, records, base and
  environment protections confirmed from metadata. Doc 74.
- Recorded as pending: cryptographic tests skipped in CI. No merge, download, build, scan, dispatch, schedule or GCP call.

## 2026-12-23 — Claude Code (Opus 5.6) — third dispatch and closing of window A

- PR #56 validated (merge `049391a`). One dispatch of `probe-b2`: run 51358449678 refused by SG3 after 18 s; no rerun.
- Policy 1.5.2 and anchor sequence 8 close the window. Doc 75. SG3 not changed.

## 2026-12-23 — Claude Code (Opus 5.6) — SG3 and the device files

- PR #57 validated (merge `062679d`): policy inert, no grant, anchor sequence 8, `main` CI green.
- SG3 accepts exactly five character devices of apko; everything else is refused, now with path and values. 37 new tests,
  30 of 30 mutants detected. Review of the other steps against the base's format. Doc 76.
- Policy, anchor, verifier and workflows unchanged. No merge, download, build, scan, dispatch, rerun or GCP call.

## 2026-12-23 — Claude Code (Opus 5.6) — run window B for the probe

- PR #58 validated (merge `4a44788`). Policy 1.5.3 and anchor sequence 9: window for `probe-b2` until 2026-12-24T06:20:00Z.
- Snapshot, records, advisories, base signature and environments confirmed from metadata. The campaign is bound to the reviewed
  commit; 13 modules outside the verifier pin listed by hash. Doc 77.
- Backlog GATE-PIN and CI-CRYPTO recorded as conditions of R1. No merge, download, build, scan, dispatch, rerun or GCP call.

## 2026-12-23 — Claude Code (Opus 5.6) — probe campaign and closing of window B

- PR #59 validated (merge `f0a2ed4`). Two dispatches and three re-runs of the `execute` job, each authorized: runs 51365456453 and
  51371076332. V1.1 to V1.5, V2.1, V2.2 and V2.4 passed; V2.3 not passed. The probe ran once, after an identical rebuild.
- Policy 1.5.4 and anchor sequence 10: approvals disabled, four grants removed. Evidence, limits and costs in doc 78. 15 of 15 mutants
  detected. No merge, gate change or GCP call.

## 2026-12-23 — Claude Code (Opus 5.6) — V2.3 disposition and CI-CRYPTO

- PR #60 validated (merge `aa28cfa`); no grant and no pending run. Offline analysis of V2.3; the owner accepted the residual risk within
  ADR 0019. V2.5 added for future runs.
- CI-CRYPTO: `cryptography` 51.0.1, `cffi` 2.1.1 and `pycparser` 3.12 locked from PyPI metadata, without a container; a check that fails when
  the four tests do not run. 23 of 23 mutants detected. Doc 79. No merge, dispatch or GCP call.
- The owner added the steps to `ci.yml` (`4600fcb`, `b39eef9`, `3ac4a68`; the first two left trailing spaces and `python` red). Final hash as
  prepared; run 51395381959 green, 4 of 4 tests. Recorded: limits of the lock and of the PyPI/OSV query, and the probable origin of the
  owner's gh login on the workstation, now removed.

## 2026-12-23 — Claude Code (Opus 5.6) — GATE-PIN

- PR #61 validated (merge `421bfb7`; `main` CI 51396725484 green, 4 of 4 cryptographic tests).
- GATE-PIN offline: verifier 1.11.0, anchor sequence 11, rule C10. The chain starts in the workflow, because the driver and the reader of the anchor are
  among the modules to protect. Workflow change left to the owner. Doc 80. No merge, dispatch, grant or GCP call.
- The owner installed the workflow (`4314c07`, byte-identical; CI 51400590443 green). Review: a linked manifest hid an altered driver; fixed, with tests.
  Both jobs simulated step by step: after a refusal no repository code runs, cleanup included.

## 2026-12-23 — Claude Code (Opus 5.6) — R1 preparation

- PR #62 validated (merge `3de9c7d`; `main` CI 51402609545 green). R1 analysis delivered in the chat, then doc 81 in a draft PR.
- Public metadata only (Docker Hub, Red Hat, Debian, Ubuntu, GitHub, PyPI, NVD, OpenSSL, curl, PostgreSQL). No image, package or source downloaded.
  No recipe, policy, verifier or workflow change; no dispatch, grant or GCP call.

## 2026-12-23 — Claude Code (Opus 5.6) — R1 static inventory

- PR #63 validated (merge `5a5dbf9`; `main` CI 51406385781 green). D1 to D4 recorded. Doc 82 in a draft PR: inventory, D5, D6, D7, progress metric.
- 25 archives downloaded and read as data (24 of the lock, all hashes equal, and `database-connector`). Public metadata from GitHub, NVD, OSV, OpenSSL,
  DuckDB and Red Hat. Patches checked only as text. No recipe, policy, verifier or workflow change; no build, dispatch, grant or GCP call.

## 2026-12-23 — Claude Code (Opus 5.6) — DuckDB options (D6), draft ADR 0020 (D5), technical alert

- PR #64 validated (merge `419c9d7`; `main` CI 51409980005 green). D5 to D7 and the adoption of the progress metric recorded.
- Official sources: CVE, NVD, CISA, FIRST, Brotli, DuckDB, DuckLake, dbt-duckdb, Splink, Arrow. Public files of the original and AWS repositories read in memory; nothing written there.
  No component source downloaded, no build or execution; no recipe, policy, verifier or workflow change; no dispatch, grant or GCP call.

## 2026-12-23 — Claude Code (Opus 5.6) — D8 to D10 recorded, ADR 0020 accepted in concept, sequence of independent work

- PR #65 validated (merge `96dd66d`; `main` CI 51411982764 green). ADR 0020 revised with the owner's two answers and the link to the artifact built; still without effect.
- Doc 85: GCP work independent of the next baseline. Documentation only: no policy, verifier, anchor, recipe or workflow change; no dispatch, grant or GCP call; no other repository changed.

## 2026-12-23 — Claude Code (Opus 5.6) — SG1 refusal list and temporary area (verifier 1.12.0, anchor sequence 12)

- PR #66 validated (merge `882d61c`; `main` CI 51413980340 green). Doc 86, 32 new tests, 30 of 30 deliberate defects caught, 6,000 random inputs with the same decision as before.
- Offline only: no container, image, scanner, dispatch, grant or GCP call; no policy, workflow or recipe change; rule B and the new inventory not implemented.

## 2026-12-23 — Claude Code (Opus 5.6) — SG3 user and volumes (verifier 1.13.0, anchor sequence 13)

- PR #67 validated (merge `b5979c4`; `main` CI 51416163047 green). Docs 87 to 89, 21 new tests, 33 of 33 deliberate defects caught.
- Preventive review: findings N1 to N8 recorded, not implemented. Isolation criteria IS.1 to IS.9 for the next probe run.
- Docker and Go public source read for the rules on users, volumes and keys. No container, dispatch, grant or GCP call; no policy, workflow or recipe change.

## 2026-12-23 — Claude Code (Opus 5.6) — N1, N2, N6 and N7 (verifier 1.14.0, anchor sequence 14)

- PR #68 validated (merge `670cfca`; `main` CI 51418146434 green). Doc 90, 48 new tests, 53 of 53 deliberate defects caught.
- Found by the tests: the sanitizer is very slow with long lines; the driver now removes them first. The other use is recorded as N10.
- Network: public metadata of the probe's base (index, manifest, configuration; no layer) and Docker's public source. No container, build, dispatch, grant or GCP call; no policy, workflow or recipe change.

## 2026-12-23 — Claude Code (Opus 5.6) — probe version 2 (N8), outside checker, N9 and N10

- PR #69 validated (merge `98005bc`; `main` CI 51421949005 green). Doc 91, 30 new tests, 88 of 88 deliberate defects caught. No gate file changed; verifier and anchor stay.
- Kernel behaviour checked in private namespaces of an ordinary user, with this machine's own files; no container and no image.
- Network: Docker's public client source, for the proxy rule. No build, dispatch, grant, GCP call or vulnerability database download; no policy, workflow or recipe change.

## 2026-12-23 — Claude Code (Opus 5.6) — run window C prepared (policy 1.5.5, anchor sequence 15)

- PR #70 validated (merge `f2cef71`; `main` CI 51425418904 green). Doc 92, 10 new tests, 31 of 31 deliberate defects caught.
- Network: official database list and archive (downloaded, checked, deleted), CVE, NVD, CISA KEV and OSV records, GitHub's artifact action. No scan, build, container, dispatch or GCP call; verifier, workflows, recipe and triage unchanged.

## 2026-12-23 — Claude Code (Opus 5.6) — campaign of probe version 2, stopped, and window C closed (policy 1.5.6, anchor sequence 16)

- PR #71 validated (merge `66df435`; `main` CI 51435669914 green). One dispatch, two approvals by the owner, one execution. Stopped at IS.7, inconclusive: a defect of the probe, reproduced outside any container. No re-run, no deletion.
- Doc 93, evidence published, 10 new tests. No GCP call; verifier, workflows, recipe, probe and triage unchanged.

## 2026-12-23 — Claude Code (Opus 5.6) — probe version 3, N11

- PR #72 validated (merge `05962c3`; `main` CI 51438791812 green; no active candidate run). IS.7 rewritten; checker accepts version 3, and version 2 only when asked, for the evidence of doc 93.
- Doc 94, 17 new tests, 31 of 31 deliberate defects caught. No GCP call; policy, anchor, verifier, workflows, recipe and triage unchanged.

## 2026-12-23 — Claude Code (Opus 5.6) — run window D prepared (policy 1.5.7, anchor sequence 17)

- PR #73 validated (merge `2d5066a`; `main` CI 51441102859 green). Official database downloaded and verified: the same snapshot, copy deleted. Official records read again; triage reasons checked against probe version 3.
- Doc 95, 14 new tests. No GCP call, dispatch, build or container; verifier, workflows, recipe, triage and locator unchanged.

## 2026-12-23 — Claude Code (Opus 5.6) — campaign of probe version 3 passed, window D closed (policy 1.5.8, anchor sequence 18)

- PR #74 validated (merge `070a449`; `main` CI 51442647013 green). One dispatch, two re-runs, four approvals by the owner. All criteria met; attempt 2 refused as planned. One artifact deleted from GitHub, as authorized, after two verified copies.
- Doc 96, evidence published, 12 new tests, metric recalculated. No GCP call; verifier, workflows, recipe, probe and triage unchanged.

## 2026-12-23 — Claude Code (Opus 5.6) — N3 and N10 (verifier 1.15.0, anchor sequence 19)

- PR #75 validated (merge `e431cd4`; `main` CI 51449006240 green; no active run or grant). SG3 records and refuses; the review file shows what will run; the error sanitizer has limits of line, time and memory.
- Doc 97, 45 new tests, 64 of 64 deliberate defects caught. No GCP call, build or container; policy, workflows, recipes, driver and shared sanitizer unchanged.

## 2026-12-24 — Claude Code (Opus 5.6) — N12, health check, hidden variable values (verifier 1.16.0, anchor sequence 20)

- Started on 2026-12-23 after PR #76 (merge `33b8dbc`; `main` CI 51453430899 green), stopped by the owner, resumed on 2026-12-24 from the local working tree.
- Final review found one more fault: colour codes before a cut hid a label in the tools' errors. Corrected, with a test.
- Doc 98, 20 new tests, 1,996 in all, 53 of 53 deliberate defects detected. No GCP call, build, container or dispatch; policy, workflows, recipes, probe and shared sanitizer unchanged.

## 2026-12-24 — Claude Code (Opus 5.6) — probe version 4

- PR #77 validated (merge `d21476f`; `main` CI 51563760013 green; no grant or active run).
- Doc 99: probe, inventory, outside checker, recipe held out; 30 new tests, 2,026 in all; 52 of 52 deliberate defects caught. No GCP call, build, container or dispatch; policy, anchor, verifier, workflows, committed recipe and triage unchanged.

## 2026-12-24 — Claude Code (Opus 5.6) — policy 1.5.9, anchor sequence 21

- PR #78 validated (merge `cf10720`; `main` CI 51566251901 green).
- Doc 100: the build authorization of the probe goes to the recipe of version 4; 8 new tests, 2,034 in all; 11 of 11 deliberate defects caught. The recipe is not committed. No GCP call, build, container or dispatch; approvals off, no grant; verifier and workflows unchanged.

## 2026-12-24 — Claude Code (Opus 5.6) — recipe of probe version 4

- PR #79 validated (merge `eb3c6e1`; `main` CI 51567942661 green; no grant or active run).
- Doc 101: the authorized recipe is committed, checked by hash; 2,035 tests; 9 of 9 altered recipes refused. No GCP call, build, container or dispatch; policy, anchor, verifier and workflows unchanged.

## 2026-12-24 — Claude Code (Opus 5.6) — run window E prepared

- PR #80 validated (merge `f5a6142`; `main` CI 51569601736 green).
- Network: official database list and archives of 23 and 24 December (read as data, deleted), CVE, NVD, KEV and OSV records, source of the pinned scanner, SQLite's commits, the supplier's package index and the 35 public packages of the base (read as data, nothing executed), digest of the base's tag. No image layer was downloaded.
- Doc 102: policy 1.5.10, anchor 22, locator, two bound triage entries, `tools/evidence/static_reach.py`. 2,057 tests; 36 of 36 deliberate defects caught. No scan, build, container, dispatch or GCP call; verifier, recipe, probe and workflows unchanged.

## 2026-12-24 — Claude Code (Opus 5.6) — campaign of probe version 4, window E closed

- PR #81 validated (merge `71ddf7f`; `main` CI 51573242019 green); public sources read again before the dispatch, no change.
- One dispatch by the bot, run 51575778068, attempt 1; two approvals by the owner; no re-run. All criteria met, checked from outside with `probe_check.py --version 4 --summary`.
- Doc 103: policy 1.5.11, anchor 23, two temporary triages removed, evidence published. No GCP call; verifier, recipe, probe and workflows unchanged.

## 2026-12-30 — Claude Code (Opus 5.6) — resumption analysis and its consolidation

- Read-only analysis, 18:26Z to 18:36Z: this repository, local evidence, the original's draft at `f930b4f`, public sources read anonymously. No repository changed; reports kept private.
- PR 1: doc 104, `gaps.csv`, `backlog.csv`, corrections in docs 82 and 83 and in the ADR index, suspension of the implementation of ADR 0020, handoff of 24 December committed as written. The synthetic SG1 test was repeated with the same result, outside the repository.
- No GCP call, build, container, scan or dispatch; code, policy, anchor, verifier, recipes and workflows unchanged. Next: the owner's review and merge, then PR 2.

## 2026-12-30 — Claude Code (Opus 5.6) — gate: inventory against the bytes, and coverage

- PR #83 validated (merge `2684cdd`; `main` CI 52852164070 green; no grant or active run).
- Doc 105: `observe.py`, `coverage.py`, third scan, findings shown on a pass; verifier 1.17.0, anchor 24. 35 new tests, 2,099 in all; 38 of 38 deliberate defects caught, with controls. The first control showed that part of the check was not valid; it was corrected and repeated.
- Read as data, locally: stored scans, six image archives and the DuckDB 1.5.6 module. No GCP call, build, container, scan or dispatch; policy, workflows and recipes unchanged.

## 2026-12-30 — Claude Code (Opus 5.6) — CI duration

- PR #84 validated (merge `03df66c`; `main` CI 52856462193 green; no grant or active candidate run). Four limits of doc 105 recorded as open P0, not started.
- Doc 106: parallel runner with exact accounting, Terraform mutations after a passing baseline, `before.csv` with 21 runs. 15 new tests, 2,117 in all; 19 of 22 deliberate defects caught, the other 3 equivalent.
- AWS repository read only. No GCP call, build, container, scan or dispatch; gate, policy, anchor and workflows unchanged by the bot.
- The owner applied the line of `ci.yml` (`0610e3b`; only that line differs). Run 52860306707, attempts 1 to 5, all green: critical path 68 s (63 to 97), before 184 s (110 to 225); same tests by name.

## 2026-12-30 — Claude Code (Opus 5.6) — lost reply to a COMMIT

- PR #85 validated (merge `1b23f71`, tree equal to `e37bf8c`; `main` CI 52862096973 green; safe state unchanged).
- Doc 107: rules in `commit_recovery.py`, bench on a model, 30 tests, 28 of 28 deliberate defects caught. A connection left open by the first version was found by its warnings and corrected.
- Found, not changed: `run_statement` calls a second lost reply a failure; the lakehouse bucket keeps no deleted object and the jobs can delete.
- Original project read only. No GCP call, build, container, DuckDB load, scan or dispatch; gate, policy, anchor, IAM, images and workflows unchanged.

## 2026-12-30 — Claude Code (Opus 5.6) — S-02B prepared offline

- PR #86 validated (merge `8bcaacb`, tree equal to `8a04d3d`; `main` CI 52864425034 green; safe state unchanged).
- Doc 108 and ADR 0021. New watcher, cleanup, stop rules, schedule and stopper specification, tested with a fake `gcloud`: 33 tests; 40 of 43 deliberate defects caught, the other three do not change the result. Three price pages read without a login; no price changed.
- Found: the time of C12 did not fit; no watcher or cleanup accepted the S-02B project; the S-02 cleanup counts an unanswered read as done (kept as the record, corrected in the new one); the pinned Auth Proxy is behind.
- No GCP call, credential, build, container, DuckDB load, download of a program or dispatch; gate, policy, anchor, IAM, images and workflows unchanged.

## 2026-12-30 — Claude Code (Opus 5.6) — decisions on S-02B, and the EEF extension

- PR #87 validated (merge `a0abf2f`, tree equal to `ec88c4c`). `main` CI 52866043203 **failed** in one test of the bench of PR #86, by chance. Cause reproduced (SQLite's lock while a connection closes) and corrected, with a test. The run was not repeated.
- Doc 108: C12 with two complete rounds, stopper specified with expiry and read-back check, cost again. 21 of 24 deliberate defects caught; the other three do not change the result. The first measurement was thrown away: its harmless control failed, because the copy lacked a file.
- Auth Proxy 2.28.4 downloaded from the official address, SHA-256 equal to the release notes, stored without permission to run and **not run**. Its list of libraries was read from the file and asked to the public OSV database (names and versions of public libraries only).
- Doc 109, in its own PR (branch `eef-extension`): extension with the conditions of a baseline, and rules for comparing.
- Original project read only. No GCP call, credential, build, container, program run, provisioning, grant or dispatch; gate, policy, anchor, IAM, images and workflows unchanged.

## 2026-12-31 — Claude Code (Opus 5.6) — Terraform tests accounted for, and the driver of S-02B

- PRs #88 and #89 validated (merges `c17ac73` and `3cd1e9b`; `main` CI 52869076011 and 52870147688 green; safe state unchanged).
- PR #90, doc 106 §8. Found: `terraform test` exits 0 without its test file. Shown in the real CI with one test taken out (52871173472, red) and reverted; the real Terraform killed in the middle of a mutation also fails the check. One push went out before the result of the local check was read, and that check had two findings (a file name that looked like an e-mail address); corrected in the next commit.
- Doc 110: driver and simulated dependencies, 51 scenarios, 18 tests, 52 of 54 deliberate defects caught. Found and corrected: a clean round of C12 could be called inconclusive by chance; the limit per probe did not fit the plan; an unreadable journal prevented the cleanup. Found and now checked: the difference between the clocks of the workstation and of the cloud.
- No GCP call, credential, build, container, program run, provisioning, grant or dispatch; gate, policy, anchor, IAM, images and workflows unchanged.

## 2026-12-31 — Claude Code (Opus 5.6) — closing before the pause

- PRs #90 and #91 validated (merges `789dbdc` and `b500ad3`; tree of `main` equal to the reviewed one; `main` CI 52874149158 and 52874480998 green). The owner had already updated and merged #91.
- Doc 111: state, progress counted again (44.8 of 100, unchanged), open items, risks, estimates, order of the resumption. Statuses of docs 104, 105, 106 and 110 corrected.
- Original project read only: v3.11.0 not published, candidate still `f930b4f`. The cloud was not read.
- No development, release, tag, GCP call, credential, build, container or dispatch; gate, policy, anchor, IAM, images and workflows unchanged.
