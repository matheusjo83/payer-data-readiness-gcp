# Handoff

## PAUSE of the GCP work: resume here (2026-12-31)

- **Read [doc 111](../111-pause-and-resumption.md) first.** `main` is `b500ad3` (PRs #90 and #91 merged), CI 52874480998 green. Policy 1.5.11, verifier 1.17.0, anchor 24 (**expires 2027-01-31**), approvals off, no grants, no campaign.
- **Do not start anything without a new brief.** G-14 and the envelope are not authorized. R1 blocked.
- Open: E06 (live adapter of S-02B), L06, GATE-P0-LIB, -VER, -COV, -PY, the residual risk of the stopper jobs, and the costs of G-08, S-01 and S-02.
- Order: costs (owner); four P0 of the gate; live adapter and S-02B; then v3.11.0 of the original, when released.
- Four local branches have commits that exist only on the workstation (doc 111 §1): do not delete them.

## Driver of S-02B, offline (2026-12-31)

- PR #88 merged as `c17ac73` (`main` CI 52869076011 green, the test that failed by chance passed) and PR #89 as `3cd1e9b` (`main` CI 52870147688 green). Policy 1.5.11, verifier 1.17.0, anchor 24, approvals off, no grants.
- Branch `terraform-tests-accounted`, PR #90, doc 106 §8: a missing Terraform test fails the CI. Shown in the real CI: run 52871173472 red without one test, then reverted.
- Branch `s02b-driver`, draft PR, [doc 110](../110-s02b-driver.md): `tools/s02b/driver.py`, `driver_sim.py`, `tests/test_s02b_driver.py`; time rules of C12 corrected in `revocation.py`. The two PRs do not depend on each other. The brief of the owner is recorded in doc 05 by PR #90.
- **Open, mandatory before the campaign:** the live adapter (E06, S02B-LIVE). Also E01, E02, E03, E07, E08, E10 and the three earlier costs.
- G-14 and the envelope are not authorized. Four P0 of the gate open. R1 blocked.

## Decisions on S-02B, and the EEF extension in its own PR (2026-12-30)

- PR #87 merged as `a0abf2f` (tree equal to head `ec88c4c`). **Its `main` CI 52866043203 is red**: one test of the bench of PR #86 failed by chance, not by the change. The model took the moment in which SQLite closes a connection for an open session. Cause reproduced and corrected in this branch.
- Branch `s02b-decisions`, draft PR, [doc 108](../108-s02b-offline-review.md) §2, §3, §5 to §7: rounds of C12, stopper in detail (`stopper_binding`, `check_stopper`), Auth Proxy 2.28.4 pinned in `tools/s02b/proxy_pin.json`. The file is in `~/.local/opt/pdr-s02b/`, without permission to run.
- Branch `eef-extension`, its own draft PR, doc 109. The two do not depend on each other.
- **Open, mandatory before the campaign:** the driver (E06, S02B-DRIVER). Also E01, E02, E03, E07, E08, E10 and the three earlier costs.
- G-14 and the envelope are not authorized. Four P0 of the gate open. R1 blocked.

## S-02B prepared offline (2026-12-30)

- PR #86 merged as `8bcaacb` (tree equal to head `8a04d3d`); `main` CI 52864425034 green. Policy 1.5.11, verifier 1.17.0, anchor 24, approvals off, no grants.
- Branch `s02b-offline`, draft PR, [doc 108](../108-s02b-offline-review.md): `tools/s02b/control.py`, `deadline.sh`, `cleanup.sh`, `entry.json`, `tests/test_s02b_control.py`, prices read again. `tools/s02/` is a protected set and was not changed.
- **G-14 and the envelope of USD 0.50 are not authorized.** `control.missing()` lists what is open. The owner decides: stopper in the cloud (E03), rounds of C12 (E04), download of Auth Proxy 2.28.4 (E05), costs of G-08, S-01 and S-02 (readable after December closes).
- Direction accepted for the lakehouse objects, conditional: [ADR 0021](../adr/0021-protection-of-lakehouse-objects.md). Open from doc 107: `run_statement` (PR 8), `gs://` adapter, real DuckLake. **L06 open.**
- Four P0 of the gate open and not started. R1 blocked; rule B suspended.

## Lost reply to a COMMIT, local bench (2026-12-30)

- PR #85 merged as `1b23f71` (tree equal to head `e37bf8c`); `main` CI 52862096973 green. CI/CD step closed by the owner. Policy 1.5.11, verifier 1.17.0, anchor 24, approvals off, no grants.
- Branch `commit-recovery`, draft PR, [doc 107](../107-lost-commit-reply.md): `lifecycle/pdr_lifecycle/commit_recovery.py`, `tools/bench/commit_faults.py`, `tests/test_commit_recovery.py`. The bench is a **model**: no DuckDB, DuckLake or PostgreSQL ran.
- **L06 stays open.** Next, each with its own authorization: adapter for DuckLake and its local run; the decision on protecting the files (doc 107 §7), then S-01B.
- Known defect, not corrected because the file is in the pipeline image: `run_statement` calls a second lost reply a failure (doc 107 §4). For PR 8.
- Open P0 of the gate, not started: GATE-P0-LIB, -VER, -COV, -PY. R1 blocked; rule B suspended.

## CI duration, and four open P0 of the gate (2026-12-30)

- PR #84 merged as `03df66c` (tree equal to head `f7e0421`); `main` CI 52856462193 green. Policy 1.5.11, verifier 1.17.0, anchor 24, approvals off, no grants, no candidate run.
- PR #85 (branch `ci-parallel`), [doc 106](../106-ci-duration.md): `tools/ci/run_tests.py`, `tools/terraform/check.sh` and one line of `ci.yml`, applied by the owner (`0610e3b`). Five runs measured: critical path from 184 s to 68 s (medians), 2,117 of 2,117 tests in each. Merged as `1b23f71`.
- **Open P0, not authorized:** GATE-P0-LIB, GATE-P0-VER, GATE-P0-COV and GATE-P0-PY in the release plan.
- The owner's `gh` login is again on the workstation, inactive, with the `workflow` scope (as in doc 79 §5). It was not used. The owner decides whether to remove it.
- R1 blocked; rule B suspended.

## Gate: inventory against the bytes, and coverage (2026-12-30)

- PR #83 merged as `2684cdd` (tree equal to head `a9ebf77`); `main` CI 52852164070 green. Policy 1.5.11, approvals off, no grants.
- Branch `gate-inventory-coverage`, draft PR, [doc 105](../105-inventory-and-coverage.md): new `observe.py` and `coverage.py`, a third scan, findings shown on a pass. Verifier 1.17.0, anchor 24. Policy, workflows and recipes unchanged.
- **R1's present recipe would be refused** (doc 105 §4). Completing its inventory is not enough: the version of copies that show none, products without a recorded answer, and the machine code of the official Python image need decisions.
- After a change in a producer: new hash in `producers.py`, then the bundle hash in the anchor.
- Next, owner-gated: review and merge. Rule B stays suspended. PRs 3 to 11 of doc 104 §3 are not authorized. R1 blocked.

## Resumption analysis consolidated, documentation only (2026-12-30)

- Branch `resumption-analysis-docs`, draft PR, from `fac7079`: [doc 104](../104-resumption-analysis.md), gaps and backlog. No code, policy, anchor, verifier, workflow or grant changed.
- **Main finding:** SG1 passes R1's own short inventory although Brotli is embedded in DuckDB (synthetic offline test). R1 is held by the owner's decision, not by the gate.
- **Next, only after the owner reviews and merges this PR:** PR 2 (GATE-INV), authorized in doc 05. No candidate before it. PRs 3 to 11 of doc 104 §3 are not authorized.
- **Owner's decision:** the implementation of ADR 0020 (rule B) is suspended; rule A unchanged. Contract 3.4.0 and `f930b4f` of the original are provisional; the baseline stays v3.10.0.
- The section below, of 2026-12-24, had stayed uncommitted and is kept as written. Its sequence is **replaced by doc 104 §3**. Still open from it: the offline diagnosis of the libraries inside DuckDB 2.0.x (doc 104 §7), and the findings not published when SG1 passes (now in PR 2). The probe's records have expired.
- One active session in this repository. R1 blocked.

## End of 2026-12-24: direction for R1 approved, nothing started

- PR #82 merged as `fac7079` (tree equal to head `152bb08`); `main` CI 51578171646 green. Policy 1.5.11, anchor 23, approvals off, no grants, no active run, temporary triages removed. The revalidation campaign of verifier 1.16.0 is closed, with all documented limits kept.
- **Owner's decisions:** DuckDB 2.0.x is the strategic direction, conditional on the security inventory and on compatibility. Baseline v3.10.0 is kept; its evolution is planned in the original project and shared by the clouds. **No rule B before the diagnosis of the embedded libraries.**
- **First activity on resumption: PR 1, offline diagnosis** of the libraries inside DuckDB 2.0.x, with the direction (doc 104) and the design of the build record. Confirm with the owner the download of the public source, to be read as data.
- Found by reading: the corrections applied to 1.5.6 would not pass even with rule B, because ADR 0020 puts the Critical flaw of httplib in case 4. The same may hold for 2.0.x. pyarrow 25.0.1 blocks the pipeline image, not R1.
- **Proposed sequence, each step with its own authorization:** (1) diagnosis, go or no-go; (external) new release of the original project; (2) gate: inventory rule, visibility of findings, rule B only if needed and not in force; (3) new baseline, ADR replacing 0018, recipe authorized; (4) recipe; (5, 6) window for a diagnostic build and closing with triage; (7, 8) window of R1 and closing.
- **Pending before R1:** when SG1 passes, the scanner's findings are not published (doc 103 §2 and §8). To be assessed in step 2, not alone.
- Dates: 2026-12-30T14:16Z, the probe's official records expire; 2027-01-13, planned DuckDB 2.0.2; 2027-02-01, second review (doc 85). R1 blocked.

## Campaign of probe version 4 passed, window E closing, policy 1.5.11, anchor sequence 23 (2026-12-24)

- PR #81 merged as `71ddf7f` (tree equal to head `6f7c2c4`); `main` CI 51573242019 green. Run 51575778068, attempt 1: GP.1 to GP.4, IS.1 to IS.11, HC.1, HC.2, EV.1, EV.2 all met. **Never re-run it.**
- Branch `window-e-closed`, draft PR, doc 103: approvals off, no grants, R1's entries back, both SQLite triages and their records removed. Merge by 14:45Z; the grants end at 15:00Z anyway.
- Evidence in `docs/evidence/probe-v4-campaign`; whole logs in two local copies. The scanner's list of findings is not published, so whether it reported the two SQLite findings was not seen.
- Next, owner-gated: merge; then the direction for R1 (DuckDB, ADR 0020), which stays blocked. The SQLite findings block again and need their own assessment for any other candidate or window.

## Run window E prepared, policy 1.5.10, anchor sequence 22 (2026-12-24)

- PR #80 merged as `f5a6142` (tree equal to head `140e112`); `main` CI 51569601736 green.
- Branch `window-e`, draft PR, doc 102. Grants from 11:30Z to **15:00Z**; latest merge 12:30Z, dispatch 12:45Z, last approval 13:45Z, closing merged 14:45Z. **Not merged by 12:30Z: close it.** Never extended.
- Two new High findings of SQLite, triaged for this probe and base only, valid until 15:00Z. **The closing PR must remove both entries and their four records**, put R1's three entries back, and use anchor 23. A test fails if they stay.
- Before the dispatch, check again that no fixed package or base was published. After approval 1, compare `summary.txt` with doc 99 §4 before asking for approval 2. Then `probe_check.py --version 4 --summary`.
- Merge, dispatch and approvals are not authorized by this preparation. R1 blocked.

## Recipe of probe version 4 in its place, offline (2026-12-24)

- PR #79 merged as `eb3c6e1` (tree equal to head `692d243`); `main` CI 51567942661 green; policy 1.5.9, anchor 21, approvals off, no grants, no active run.
- Branch `probe-v4-recipe`, draft PR, doc 101: `candidates/probe-b2/Dockerfile` is the authorized recipe (`e5ad103f…`). Tests of the older policies use `RECIPE_V3` of `tests/gate_fixtures.py`.
- Next, **not authorized**: the window (anchor 22; new database, triage, four grants), one run with two approvals and no re-run, the closing (anchor 23), as in doc 99 §5. Records expire 2026-12-30T14:16Z. R1 blocked. Repeat the limit of doc 100 §4 in the campaign's report.

## Policy 1.5.9, anchor sequence 21, offline (2026-12-24)

- PR #78 merged as `cf10720` (tree equal to head `a3fa5eb`); `main` CI 51566251901 green; no active run.
- Branch `policy-1-5-9`, draft PR, doc 100. One field changed: the probe's recipe hash. Approvals off, no grants, verifier 1.16.0.
- **Next, already authorized, but only after the owner merges this one and `main` CI is green**: a draft PR that puts the recipe of doc 99 §3 in `candidates/probe-b2/Dockerfile` (`RECIPE` in `tests/probe_v4_fixtures.py`), with hash `e5ad103f…`. Never both open. Tests that name the old committed recipe need updating there.
- Then the window (anchor 22), one run and the closing (anchor 23): not authorized. Records expire 2026-12-30T14:16Z. R1 blocked. The report of HC.1 and HC.2 must repeat the limit of doc 100 §4.

## Probe version 4, offline (2026-12-24)

- PR #77 merged as `d21476f` (tree equal to head `a4ea4fe`); `main` CI 51563760013 green; verifier 1.16.0, anchor 20, policy 1.5.8 closed: approvals off, no grants, no active run.
- Branch `probe-v4`, draft PR, doc 99. New criteria HC.1, HC.2, EV.1 and EV.2; IS.1 to IS.11 unchanged. No gate, policy, anchor, workflow or triage change.
- **The new recipe is not in `candidates/`**: the `images` check would refuse it until a merged policy authorizes its hash. It is quoted in doc 99 §3 and in `tests/probe_v4_fixtures.py`.
- Next (owner-gated): merge; policy 1.5.9 with the recipe's hash (anchor 21); the recipe; window (anchor 22); one run, two approvals; closing (anchor 23). Official records expire 2026-12-30T14:16Z. R1 blocked. V2.3 not passed. Global progress about 45%.

## N12, health check, hidden variable values: verifier 1.16.0, anchor sequence 20, offline (2026-12-24)

- PR #76 merged as `33b8dbc`, `main` CI 51453430899 green; `main` closed (policy 1.5.8, approvals off, no grants). Branch `gate-n12-env`, draft PR, doc 98. No workflow, policy, recipe, probe or shared sanitizer change.
- New pinned module `text_guard.py` (16 pinned files). `--no-healthcheck` is in the container's command, so IS.1 to IS.11 need new evidence.
- **To decide (doc 98 §6):** probe version 4, recommended, or version 3 as it is.
- Next (owner-gated): merge; that decision; then one consolidated revalidation, two approvals and no re-run (anchors 21 and 22). No window is authorized. R1 blocked. V2.3 not passed. Global progress about 45%.

## N3 and N10: verifier 1.15.0, anchor sequence 19, offline (2026-12-23)

- PR #75 merged as `e431cd4`; `main` closed (policy 1.5.8, approvals off, no grants). Branch `gate-n3-n10`, draft PR, doc 97. No workflow, policy, recipe or container driver change.
- Evidence of probe version 3 belongs to verifier 1.14.0. Doc 97 §5 says what still applies and what needs a new run. New finding N12 (container output), not corrected.
- Next (owner-gated): merge; short validation of 1.15.0 with the probe (anchors 20 and 21), before R1. R1 blocked. V2.3 not passed. Global progress about 45%.

## Campaign of probe version 3 passed, window D closed: policy 1.5.8, anchor sequence 18 (2026-12-23)

- PR #74 merged as `070a449`; run 51445449879, three attempts: GP.1 to GP.4, IS.1 to IS.11 and V2.5 (case omitted) passed. Never re-run it. One artifact deleted, with record.
- Branch `probe-window-d-closed`, draft PR, doc 96. **Merge soon: until then the window is open to 2026-12-24T06:20Z**, though nothing starts by itself.
- Global progress about 45%. Next (owner-gated): merge; N3 and N10, before R1. R1 blocked. V2.3 not passed.

## Run window D for probe version 3: policy 1.5.7, anchor sequence 17 (2026-12-23)

- PR #73 merged as `2d5066a`, `main` CI 51441102859 green. Branch `probe-window-d`, doc 95, merged in PR #74. The window opened with the merge and ends at 2026-12-24T06:20Z; last job start 02:20Z; never renewed.
- Then, each authorized: one dispatch, two re-runs, deletion of attempt 1's evidence file after it is saved; closing PR with anchor 18. Nothing of version 2 counts.
- If it expires unmerged: close the PR without merge. N3 and N10 before R1. R1 blocked.

## Probe version 3: IS.7 corrected offline, N11 (2026-12-23)

- PR #72 merged as `05962c3`: policy 1.5.6, anchor 16, approvals disabled, no grants, `main` CI 51438791812 green.
- Branch `probe-v3-is7`, doc 94, merged in PR #73. Probe and outside checker only; policy, anchor, verifier, workflows and recipe unchanged.
- Next (owner-gated): merge; then a new window PR with anchor 17. N3 and N10 stay before R1. R1 blocked.

## Campaign of probe version 2 stopped at IS.7, window C closed: policy 1.5.6, anchor sequence 16 (2026-12-23)

- PR #71 merged as `66df435`; run 51436099481, attempt 1 only: build passed, ten of eleven criteria applied, **IS.7 inconclusive** (`ENOENT` in `/proc`). Never re-run it.
- Branch `probe-window-c-closed`, doc 93, merged in PR #72: window closed.
- V2.5 pending; V2.3 not passed. No artifact deleted. Whole evidence in two local copies, selected files in `docs/evidence/probe-v2-campaign`.
- Next (owner-gated): merge; N11 (correction of the probe); then a new window, with new triage entries. R1 stays blocked by N3.

## Run window C for probe version 2: policy 1.5.5, anchor sequence 15 (2026-12-23), prepared only

- PR #70 merged as `f2cef71` (tree equal to head `335b7e2`); `main` CI 51425418904 green.
- Branch `probe-window-c`, draft PR, doc 92. **The window opens with the merge**; grants end 2026-12-24T06:20Z, last job start 02:20Z. No renewal: if it expires, a new authorization.
- Same snapshot as windows A and B: it is still the newest one published. A later one will need more triage entries (doc 92 §7).
- R1's build and pull entries are absent from 1.5.5; the closing policy puts them back (`gate_fixtures.R1_BUILDS`, `R1_PULLS`).
- **To decide with the dispatch:** deletion of attempt 1's published evidence, after it is saved, so that attempt 3 can publish (doc 92 §5).
- Next (owner-gated): merge; dispatch naming the merge commit; four approvals; closing PR (anchor 16). R1 stays blocked.

## Probe version 2 and outside checker (2026-12-23), offline, anchor unchanged

- PR #69 merged as `98005bc` (tree equal to head `0826f2a`); `main` CI 51421949005 green, 1,838 tests.
- Branch `probe-v2`, draft PR, doc 91. N8 done offline: `probe.py` version 2, three results, exit codes 0, 10 and 11. `inventory.json` and five triage texts follow it; the Dockerfile does not change.
- IS.10: `tools/evidence/probe_check.py`, outside the gate, over the published files and the job's log.
- Verifier 1.14.0 and anchor 14 unchanged: no gate file changed. The window PR stays anchor 15.
- N9: cause read in Docker's source; IS.11 shows it. N10: assessed, not implemented; recommended together with N3, before R1.
- Next (owner-gated): merge; window PR; probe run. The official records of the findings expire on 2026-12-30 14:16Z. R1 stays blocked by N3.

## Container output, swap, command and layer lists: verifier 1.14.0, anchor sequence 14 (2026-12-23), offline

- PR #68 merged as `670cfca` (tree equal to head `ab75b34`); `main` CI 51418146434 green.
- Branch `driver-output-swap`, draft PR, doc 90. New pinned module `container_run.py` (15 pinned files). N1, N2, N6 and N7 of doc 88 done offline.
- Classification in doc 88 §4: **N8 blocks the probe, N3 blocks R1**; N4, N5 and N10 are future improvements; N9 is checked by the probe (IS.11).
- Probe base read by digest, metadata only: user 65532, no volumes.
- Doc 89 consolidated: criteria IS.1 to IS.11 and the whole window in §5.
- Next (owner-gated): merge; window PR with probe version 2 (anchor 15). R1 stays blocked.

## SG3 user and volumes: verifier 1.13.0, anchor sequence 13 (2026-12-23), offline

- PR #67 merged as `b5979c4` (tree equal to head `b94b655`); `main` CI 51416163047 green.
- Branch `sg3-user-volumes`, draft PR, docs 87 to 89. SG3 accepts only `UID` or `UID:GID` in plain decimal, UID not zero, and no declared volume.
- Eight findings recorded, none implemented (doc 88). Recommended before the probe's window: N1, N6 and N7, all in the driver.
- Criteria IS.1 to IS.9 for the probe are fixed (doc 89); the probe's code changes in the window PR. Check there first whether the base declares a volume.
- Next (owner-gated): merge; decision on doc 88 §3; window PR (anchor 14, or 15 if the driver changes first). R1 stays blocked.

## SG1 refusal list and temporary area: verifier 1.12.0, anchor sequence 12 (2026-12-23), offline

- PR #66 merged as `882d61c` (tree equal to head `c88698e`); `main` CI 51413980340 green.
- Branch `gate-diag-tmpfs`, draft PR, doc 86. No workflow, policy or recipe change; approvals disabled, no grant. Rule A applies.
- `print_refusal` runs only after SG1 refused; the list is never read by a decision. The container options are asserted as one exact command.
- Open (doc 86 §5): SG3 does not refuse `0:0` as user, nor volumes declared by the image. Recommended before the probe's window.
- Next (owner-gated): merge; decision on that; window PR; probe run. R1 stays blocked.

## D8 to D10 recorded and sequence of independent work (2026-12-23), documentation only

- PR #65 merged as `96dd66d` (tree equal to head `f1531c7`); `main` CI 51411982764 green, 1,737 tests, 4 of 4 cryptographic tests.
- Branch `d8-d10-records`, draft PR: ADR 0020 **accepted in concept, not in force** (rule A applies); doc 85 with the sequence.
- The gate PR of doc 81 §10 is split: only the SG1 diagnostic and the temporary area now; the inventory rule waits for rule B (doc 85 §3).
- Next (owner-gated): merge; authorization of the generic gate PR; the owner's reading of Cloud Billing Reports. R1 stays blocked.

## DuckDB options, draft ADR 0020 and alert (2026-12-23), documentation only

- PR #64 merged as `419c9d7` (tree equal to head `0449dce`); `main` CI 51409980005 green, 1,737 tests, 4 of 4 cryptographic tests.
- Branch `r1-duckdb-options`, draft PR: docs 83 and 84, ADR 0020 as a **draft, not in force**. Rule A applies. Other repositories were only read.
- Two more unreleased Parquet corrections exist in DuckDB's 1.5 branch; the baseline has one macro that fails on 2.0; pyarrow 25.0.1 also carries an affected Brotli.
- Next (owner-gated): merge and decisions D8 to D10 (doc 83 §8). Gate PR and probe run are independent. R1 stays suspended.

## R1 inventory (2026-12-23), documentation only

- PR #63 merged as `5a5dbf9` (tree equal to head `f0877ac`); `main` CI 51406385781 green, 1,737 tests, 4 of 4 cryptographic tests.
- Branch `r1-inventory-doc`, draft PR, doc 82. The 25 archives were read as data, outside the repository; nothing was run, installed or built.
- **DuckDB 1.5.6 contains Brotli 1.1.0, affected by CVE-2026-111497 (Critical, exploited).** The 1.5 line has no fix yet. The recipe also has three more defects.
- Next (owner-gated): merge and decisions D5 to D7 (doc 82 §9). The recipe PR waits for D6. R1 stays blocked.

## R1 preparation (2026-12-23), documentation only

- PR #62 merged as `3de9c7d` (tree equal to head `77753df`); `main` CI 51402609545 green, 1,737 tests, 4 of 4 cryptographic tests.
- Branch `r1-prep-doc`, draft PR, doc 81. Ten problems of the R1 recipe with a proposed solution each; nothing implemented.
- The two that were not known before: OpenSSL 3.6 is out of support, so a clean scan would mislead; SG1 refuses without naming the findings.
- Next (owner-gated): merge and decisions D1 to D5 (doc 81 §11). Then one PR for gate and policy, then the recipe. R1 stays blocked.

## GATE-PIN: verifier 1.11.0, anchor sequence 11 (2026-12-23), offline

- PR #61 merged as `421bfb7` (tree equal to head `882bfca`); `main` CI 51396725484 green, 4 of 4 cryptographic tests.
- Branch `gate-pin`, draft PR, doc 80. `producers.py` pins the 13 modules and `candidate.yml`; the workflow checks the gate before any code runs.
- The owner installed `candidate-v2.yml` as `.github/workflows/candidate.yml` (`4314c07`, identical). A bypass through a linked manifest was found in the
  review and fixed in `producers.py`; the anchor has the new hash (doc 80 §5).
- Any change of `security/trust/gcp.json` must be reviewed as a change of the whole gate.
- Changing any pinned file now needs a new hash in `producers.py` and a new anchor sequence (doc 80 §4).
- Next (owner-gated): merge. R1 stays blocked.

## V2.3 disposition and CI-CRYPTO (2026-12-23)

- PR #60 merged as `aa28cfa`; `main` CI 51373857367 green. Window B closed: policy 1.5.4, anchor sequence 10, no grant.
- Branch `ci-crypto`, draft PR, doc 79. V2.3 stays not passed, residual risk accepted within ADR 0019 only. V2.5 is pending and prospective:
  in the next campaign with a re-run, save the raw approval listing before each re-run.
- CI installs `cryptography` from `tools/requirements/crypto.txt`; `check_crypto_tests.py` fails if any of the four tests did not pass.
  Regenerate the lock with `lock_crypto.py`; `lock.sh` stays blocked. Limits of the lock and of the PyPI/OSV query: doc 79 §3.
- The owner added the steps to `ci.yml` in the browser; `3ac4a68` green, run 51395381959, 4 of 4 tests.
- The owner's gh login was back on the workstation and was removed (doc 79 §5). Never use it; workflow changes only in the browser.
- Next (owner-gated): merge; then GATE-PIN in its own PR. R1 stays blocked.

## Probe campaign finished, window B closed: policy 1.5.4, anchor sequence 10 (2026-12-23)

- PR #59 merged as `f0a2ed4`; `main` CI 51365041725 green. Runs 51365456453 (attempts 1 to 4) and 51371076332: V1.1 to V1.5, V2.1, V2.2 and
  V2.4 passed; **V2.3 not passed** (the API lists only the current attempt). Never rerun them.
- Branch `policy-1-5-4-close-window-b`, draft PR, doc 78: approvals disabled, no grant. Evidence in `docs/evidence/probe-b2-campaign`.
- Until its merge the window is open, to 2026-12-24T06:20:00Z: no dispatch and no approval.
- Next (owner-gated): merge; decision on V2.3; GATE-PIN and CI-CRYPTO before R1. R1 stays blocked.

## Run window B: policy 1.5.3, anchor sequence 9 (2026-12-23), offline

- PR #58 merged as `4a44788`; `main` CI 51363201615 green.
- Branch `policy-1-5-3-window-b`, draft PR, doc 77: approvals enabled and four scanner grants until 2026-12-24T06:20:00Z; same snapshot,
  still the most recent one.
- After the merge: compare the merge tree with the reviewed head, give the owner the full commit, then wait for the dispatch
  authorization. Before each approval check the run's commit and the SG3 hash (doc 77 §3). No other merge into `main` meanwhile.
- First dispatch by about 22:00Z; no job approved after 02:20Z; closing PR with anchor sequence 10 at the end or at the first stop.
- **Before R1 (doc 04):** GATE-PIN and CI-CRYPTO. R1 stays blocked.

## SG3 accepts the five apko devices, strictly (2026-12-23), offline

- PR #57 merged as `062679d`; `main` CI 51360357962 green. Window A closed: policy 1.5.2 inert, anchor sequence 8.
- Branch `sg3-image-devices`, draft PR, doc 76: constant allowlist in `sg3_image.py`; the evidence gains `devices` and
  `module_sha256`. SG3 is outside the verifier bundle, so policy, anchor and verifier do not change.
- Still [H]: that the refused entries were those five; database import and scans on the real runner.
- Next (owner-gated): merge; new window (policy 1.5.3+, anchor sequence 9+, new snapshot; records valid until
  2026-12-30T14:16:37Z); dispatch for V1/V2. Separate decision: pin the evidence-producing modules (doc 76 §5). R1 blocked.

## Window A closed after the first stop: policy 1.5.2, anchor sequence 8 (2026-12-23), offline

- PR #56 merged as `049391a`. Run 51358449678, attempt 1: unexpected failure in SG3 (`device or fifo in layer`). V1/V2 not
  validated. Never rerun it.
- Branch `policy-1-5-2-close-window-a`, draft PR, doc 75. **SG3 is changed only after its merge.**
- Next: draft PR about the device files (conditions in doc 05). Then a new window (anchor sequence 9 or later) and dispatch, each
  with its own authorization. R1 stays blocked.

## Run window A: policy 1.5.1, anchor sequence 7 (2026-12-23), offline

- PR #55 merged as `53d3937`; `main` CI 51356337848 green.
- Branch `policy-1-5-1-window-a`, draft PR: approvals enabled and four scanner grants until 2026-12-24T06:20:00Z; doc 74.
- After the merge (owner-gated): dispatch of `probe-b2` by about 22:00Z; no job approved after 02:20Z; then the closing PR
  (anchor sequence 8). R1 stays blocked: approve no run of another candidate.
- **Pending:** the 4 cryptographic tests of `tests/test_image_signature.py` are skipped in CI (no `cryptography`); they pass
  locally only. Needs its own PR and authorization.

## Probe recipe and triage on the new base (2026-12-23), offline

- PR #54 merged as `cab065e`; policy 1.5.0 and anchor sequence 6 in effect, inert.
- Branch `probe-chainguard-recipe-triage`, draft PR: Dockerfile `6af6e1df…`, triage of 7 CVEs, CVE Program and NVD records,
  `tools/security/verify_image_signature.py` with its public documents; doc 73.
- **The records expire at 2026-12-30T14:16:37Z**, rebuild included. A new High, Unknown or Critical finding blocks.
- Next (owner-gated): merge; window PR (policy, anchor sequence 7), first viable window until 2026-12-24T02:20Z for the last
  start, with the committed database snapshot; then dispatch for V1 and V2. R1 stays blocked.

## New probe base: policy 1.5.0, anchor sequence 6 (2026-12-23), offline

- PR #53 merged as `8088d0e`; `main` CI 51347696252 green; gate 1.10.0 in effect.
- Branch `policy-probe-base-anchor-seq6`, draft PR: policy 1.5.0 (`e0dd7595…`), inert; doc 72 with the recipe's exact text
  and hash; tests `test_policy_1_5.py`. The probe's Dockerfile on `main` is the old one and no longer authorized.
- Next (owner-gated): merge; then the Dockerfile with its triage, collecting the official records last and only when a
  window is foreseeable (valid 7 days, checked again at the rebuild; doc 72 §4). R1 stays blocked.

## SG1 and findings of unknown severity (gate 1.10.0, anchor sequence 5) (2026-12-23), offline

- PR #52 merged as `6146721`; `main` CI 51344586173 green; run window closed.
- Branch `sg1-unknown-severity`, draft PR: `tools/security/gate/unknown_severity.py`, the collector
  `tools/security/severity_evidence.py`, anchor sequence 5, tests `test_unknown_severity.py`; doc 71. Policy unchanged (1.4.2).
- Next (owner-gated): merge; then policy and anchor sequence 6 for the new probe base; then its Dockerfile with one
  triage entry per Unknown finding (records valid for 7 days). R1 stays blocked.

## PR D: run window closed (policy 1.4.2, anchor sequence 4) (2026-12-23), offline

- PR #51 merged as `4f666b1`; `main` CI 51342673515 green.
- Branch `pr-d-close-run-window`, draft PR: policy 1.4.2 (`a69ba2e0…`), approvals disabled, no grant; anchor sequence 4;
  tests `test_policy_1_4_2.py`; doc 70.
- Until the merge, 1.4.1 stays active; its grants expire at 2026-12-24T06:20:21Z in any case. Do not dispatch.
- Next (owner-gated): merge; then the new probe base (proposal delivered to the owner, not implemented). R1 stays blocked.

## Probe base triage (2026-12-23), offline

- PR #50 merged as `4e63910`; `main` CI 51340896842 green.
- Branch `probe-base-high-triage`, draft PR: `security/candidates/probe-b2.triage.json`, probe specification, doc 69.
- **The probe stays blocked with this base:** 11 CVEs need an updated base, and two newer perl findings are probably Critical.
- Next (owner-gated): choose the path of doc 69 §6 (new base, policy version, anchor sequence, new window); PR D if the
  current window is to be closed early. R1 is blocked by the same base.

## Scanner container fix after the second probe run (2026-12-23), offline

- PR #49 merged as `c3976b0`; `main` CI 51336979837 green.
- Run 51337340974 attempt 1 (`probe-b2`): `db_unavailable` at the database import, nothing executed, V1/V2 not validated.
  Do not rerun it.
- Branch `fix-scanner-container-user`, draft PR: scanner containers under the runner's user, private directories (doc 68).
- **Blocker for the next dispatch:** the probe's base has High findings without triage, so SG1 will most likely refuse
  (doc 68 §4). The owner decides first. R1 uses the same base.

## Docker build fix after probe attempt 1 (2026-12-23), offline

- PR #48 merged as `61aa517`; `main` CI 51333119849 green; policy 1.4.1 active until 2026-12-24T06:20:21Z.
- Run 51333499319 attempt 1 (`probe-b2`): `build_failed`, nothing executed, V1/V2 not validated (doc 67 §1). Do not rerun it.
- Branch `fix-candidate-docker-build`, draft PR: private buildx configuration, containerd image store on the hosted
  runner, sanitized Docker errors; tests `test_candidate_docker_adapter.py`; doc 67.
- Next (owner-gated): merge by about 20:00Z, then a new `probe-b2` dispatch; R1 and PR D stay separate.

## PR C: policy 1.4.1, database locator, anchor sequence 3 (2026-12-23)

- PR #47 merged as `e7828b4`; `main` CI 50928347109 green. HEAD 2: retention holds for the snapshot observed (doc 65 §1).
- Branch `policy-1-4-1-anchor-seq3`, draft PR:
  - policy 1.4.1 (`f4c16071…`): approvals enabled, four scanner grants until 2026-12-24T06:20:21Z;
  - `security/vulnerability-db.json`: snapshot built 2026-12-23T06:20:21Z;
  - anchor sequence 3; tests `test_policy_1_4_1.py`; doc 66.
- Next (owner-gated):
  - merge by about 2026-12-23 20:00Z, otherwise a new snapshot (PR C′);
  - dispatch the probe, then R1; last job start 2026-12-24T02:20:21Z;
  - PR D: approvals disabled, grants removed, anchor sequence 4.

## Pinned scanner database snapshot (2026-12-21), offline

- PR #45 merged as `fff1f3c` (policy 1.4.0, anchor 2). PR #46 merged as `6af27f6` (probe Dockerfile
  `02e2da8d…`).
- Branch `db-fetch-pinned-snapshot`:
  - `build_pipeline.db_fetch` takes the locator path, uses `DB_BASE` only, refuses redirects, has a size bound
    and returns `db_unavailable` on error;
  - `load_db_locator` reads `security/vulnerability-db.json`, which is added in PR C;
  - freshness and grant window are checked five times with the real clock (`candidate_run` passes the system
    clock);
  - tests `test_db_pinned_snapshot.py`; doc 65.
- Pending:
  - HEAD 2 of `vulnerability-db_v6.1.11_2026-12-21T00:21:05Z_1797834386.tar.zst` after about 2026-12-22 06:30Z,
    when the owner resumes (no schedule);
  - then PR C (doc 65 §4).

## PR A: policy 1.4.0, anchor sequence 2 (2026-12-21), offline

- PR #44 merged as `d715a0c` (phase 0; `main` CI 50923226231 green).
- Branch `policy-1-4-0-anchor-seq2`:
  - policy 1.4.0 (`37a3632a…`): probe build authorization; two `candidate-base` pull authorizations;
  - anchor sequence 2;
  - `guard.require_pull` gains a `purpose` (the images workflow's path is not widened);
  - tests `test_policy_1_4.py`, plus updated committed-state expectations; doc 64.
- Next (owner-gated):
  - PR B: the probe Dockerfile only;
  - optional `db_fetch` by pinned path (doc 64 §3);
  - PR C: grants, approvals and anchor 3, just before the window.

## Phase 0: pulls, probe, R1 spec (2026-12-21), offline

- PR #43 merged as `f96e748` (anchor sequence 1 on `main`; `main` CI green).
- Branch `phase0-pulls-spec-probe` from `f96e748`:
  - `build_pipeline` checks the scanner grants before any build, then pulls by digest:
    - the Dockerfile's external images, each in `pull_authorizations`;
    - the scanner image, under its `pull` grant.
  - Pulls are anonymous and digest-verified. `sg2_build.external_images` lists the images; `guard.require_pull`
    checks entry shape.
  - Specs `security/candidates/duckdb-d.json` (from the lock) and `probe-b2.json`.
  - Probe files committed; the probe Dockerfile (`02e2da8d…`) is held out (doc 63 §3).
- The verifier bundle is unchanged: the policy validator was left alone on purpose, so the anchor pins still hold.
- Next (owner-gated): PR A (policy 1.4.0: probe build authorization, pull authorizations; anchor sequence 2),
  PR B (probe Dockerfile), PR C (grants, approvals; anchor sequence 3) just before the window (doc 63 §5–6).

## Trust anchor, B2 (2026-12-21), offline

- PR #41 merged as `367ca3b`; PR #40 merged as `8d89cb1` (R1 Dockerfile on `main`); PR #42 (owner, template v2
  byte-identical, one-off bot approval, no precedent) merged as `cfadea9`; `main` CI green each time.
- Environment `gcp-candidate-build` created by the owner and checked read-only; `gcp-candidate` unchanged.
- Branch `anchor-gcp-seq1`: `security/trust/gcp.json` (modality `github-environment`, sequence 1, policy pin
  `f18f1eba…`, verifier pin `cb00427f…`), `tests/test_trust_anchor_gcp.py`, doc 62, records.
- Approvals disabled, no grants: every run still refuses. The next policy change must move the anchor to sequence
  2 in the same PR (doc 62 §3).
- Next (owner-gated): run-authorization PR (scanner grants with a DB snapshot under 24 h, approvals, anchor
  sequence 2), then the V1–V3 campaign.

## images check for candidate Dockerfiles (2026-12-21), offline

- PR #39 merged as `87c1b55` (tree equal to head `9c1f00f`); `main` CI 50895461874 green; policy 1.3.0 trusted.
- PR #40 (`r1-dockerfile`, Dockerfile `a5fd7341` identity verified) blocked by `images` (`build_not_authorized`);
  kept open, unchanged.
- `ci_images.py`: state `candidate_recipe_static` for `candidates/<id>/Dockerfile` (one exact trusted authorization,
  image `pdr-candidate/<id>:<tag>`, SG2); never `build_authorized`; workflow unchanged. Doc 61;
  `tests/test_ci_images_candidates.py`.
- Next: after merge, validate; merge `main` into PR #40 and re-run its checks; owner merges.

## Policy 1.3.0 and no schedules (2026-12-21), offline

- PR #38 merged as `c486e01` (tree equal to head `49a9f86`); `main` CI 49951143356 green.
- Policy 1.3.0: contract 1.3, `advisory_sources` (OSV), types `source-archive` and `native-tool` (narrow origins),
  one build authorization (R1 Dockerfile `a5fd7341`). Approvals disabled; no grants. Doc 60;
  `tests/test_policy_1_3.py`.
- `check_workflows` W4: no `schedule` trigger in active workflows (owner, 2026-12-21). None existed.
- Next: Dockerfile-only PR after merge (judged by policy 1.3.0); grants go into a run-authorization PR.

## Contract 1.3 (2026-12-17), offline

- PR #37 merged as `86931b9` (tree equal to head `d58d6b1`); `main` CI 49947132160 green.
- Gate 1.9.0: `artifact.inputs`, `artifact.built`, `evidence.supplementary_sha256`; spec 1.1 (inputs, built,
  inventory from the image); `supplementary.py` (OSV by commit, positive control, identity from the verified
  archive); SG4 compares the policy's contract. Doc 59; `tests/test_contract_1_3.py`.
- Committed policy names 1.2: approves nothing until the owner's policy PR (1.3, `advisory_sources`, types, build
  authorization, grants). Dockerfile still held out (doc 58 §7).

## R1 DuckDB D, offline part 2 (2026-12-17)

- PR #36 merged as `e4f0afa`; `main` CI green.
- 24 sources recorded twice (equal; published hashes matched); `candidates/duckdb-d/` recipe, lock, inventory
  generator, draft spec; doc 58 §6.
- Blocker: contract 1.2 cannot bind build inputs that are not image binaries; contract 1.3 proposed (owner).

## R1 DuckDB D, offline part 1 (2026-12-17)

- PR #35 merged as `5065a0c`; `main` CI green.
- Gate 1.8.0: (a) early approval check before the rebuild, final SG4 check unchanged and re-reads the history;
  (b) one build per job in B2 (cross-job comparison), two in the signature path.
- `lock_record.py`, `candidates/duckdb-d/sources.json`, `selfcheck.py`, doc 58.
- Blocked on identities: recording the source hashes needs a download authorization (USD 0); base image digest
  lookup read-only. Then Dockerfile, inventory, policy PR text.

## R0 (2026-12-17): generic candidate build pipeline, offline

- PR #33 merged as `a6e2f33`; `main` CI green. ADR 0019 accepted conditionally (doc 57 §4 criteria).
- `build_pipeline.py` (gate 1.7.0): spec from the commit, SG0, SG2 before builds, two deterministic builds
  compared, SG3, pinned scanner with grants and a pinned DB snapshot, SG1, record. Doc 57.
- SG1 metrics ratio is now an integer (strict JSON stage records).
- Next: owner installs template v2 and creates `gcp-candidate-build` after R0 merge; then R1 (DuckDB spec) brief;
  first real validation (V1-V3) needs its own authorization.

## A24A-SIGN.3-GH B2 (2026-12-16): environment approval bound to the image, offline

- PR #32 merged as `9cf52d6`; `main` CI green.
- Gate 1.6.0: anchor schema 1.1 with one modality; `env_approval.py`; driver `build`/`run`; template
  `candidate-v2.yml` (inactive); rules C1-C9; `tests/test_security_gate_b2.py`. ADR 0019 proposed.
- Pending owner decisions: accept ADR 0019 and the limited D5 acceptance; create `gcp-candidate-build`; commit the
  anchor; install v2; enable approvals; authorize a first run. Open [H]: token access to the approvals endpoint,
  re-run behaviour, real build reproducibility (R0).
- Next: R0 (generic SG0-SG3 build pipeline), separate PR.

## A24A-SIGN.3-GH activation (2026-12-16): workflow installed, nothing enabled

- **PR #30:** merged as `dc210ce`. The owner approved gate 1.5.0 and the UP/UV check, with its PIN
  limitation.
- **PR #31:** `.github/workflows/candidate.yml`, byte-identical to the template, merged by the owner as
  `147015e`. The bot's review was a one-off mechanical identity check (doc 56 §7.1).
- **Still missing:** a trust anchor (waits for D6, deferred), a candidate pipeline and approvals (disabled).
- **Workflow state:** active, with no runs. The agent does not dispatch it without an authorization naming
  the run.
- **Next:** the remediation sequence, as a proposal outside the repository; each step needs its own brief.

## A24A-SIGN.3-GH option B (2026-12-16): FIDO flags reader

- **PR #29:** merged as `b9aef73`; CI green.
- **Option B is feasible and implemented:** `sk_flags.py` reads UP and UV from the exact bytes `ssh-keygen`
  verified. The flags are signed (`PROTOCOL.u2f`, `ssh_ed25519_sk_verify`); synthetic vectors prove it with
  the real `ssh-keygen`.
- **Rule:** UP and UV are both required. UV does not prove a PIN specifically.
- **Version:** gate 1.5.0.
- **Unchanged:** D6 deferred, approvals disabled, workflow not installed.

## A24A-SIGN.3-GH fix (2026-12-16): presence check blocked, fail closed; records

- **PR #28:** merged by the owner as `2f9abaa`; `main` CI green; template SHA-256 `ab66d8f1…`.
- **Finding:** no released OpenSSH enforces FIDO presence or PIN in `ssh-keygen -Y verify`.
  - The `allowed_signers` options exist only in master.
  - ssh-keygen 10.2 refuses them as "unknown key option".
- **Fix:** in runner mode every signature is refused (`user_presence_unverifiable`). Gate 1.4.1.
- **Ways forward (owner decision):** a future OpenSSH release, or a strict SSHSIG flag parser.
- **Other decisions:** D6 deferred; no purchase, no key.
- **FinOps:** owner statement about a My First Project storage charge, recorded as a ledger observation
  outside the experiment; not reconciled.
- **Workflow installation:** still to do, with the bot's approval only on explicit owner authorization.

## A24A-SIGN.3-GH (2026-12-16): signed candidate runs on hosted runners, offline

- **PR #27:** merged by the owner as `8cab049`; `main` CI green. The owner approved contract 1.2 and
  policy 1.2.1.
- **Run binding:** the owner signs a run envelope bound to repository, workflow, run, attempt, commit,
  record, image, policy, nonce and validity. Replay is refused.
- **Signature transport:** an issue comment, treated as untrusted data.
- **Trust anchor:** `security/trust/gcp.json` on `main`, read from git with full history and a strictly
  increasing sequence. Hardware signer keys only. No anchor is committed yet.
- **Driver:** `tools/security/gate/candidate_run.py` (prepare, execute, cleanup); `PIPELINES` is empty.
- **Workflow:** inactive template `candidate.yml`, enforced by rules C1–C8.
- **Version:** gate 1.4.0. Approvals stay disabled.
- **Details:** doc 56.
- **Owner decisions pending:**
  - D6, hardware key;
  - the activation procedure (§7);
  - the trust-anchor PR;
  - enabling approvals.

## A24A-SIGN.R (2026-12-16): stage-record binding, offline

- **R1:** SG4 binds every SG1 and SG2 record to its exact subject: the component set, the scan targets by
  type, the result hashes of the signed scan files, and the build named in the authorization.
  - Authorization contract 1.2 adds `artifact.build`; 1.0 and 1.1 are refused.
- **R2:** SG5 requires one consistent ordered layer list from every SG3 record and always compares it.
- **R3:** doc 18 has T-19 (WSL interop elevation, D5 residual, not accepted) and T-20.
- **Versions:** gate implementation 1.3.0; policy 1.2.1. Only `approval.contract` changed in the policy;
  approvals stay disabled.
- **Details:** doc 55.
- **Next:** SIGN.3-GH, which needs its own brief.

## A1 transition (2026-12-16): shared automation identity, records PR

- **Identity:** the agent acts on GitHub as the machine account `payer-readiness-bot` (classic token
  `repo`, `read:org`, `gist`; no `workflow`).
  - It is a write collaborator on the AWS and GCP repositories only.
  - The owner's gh credential is no longer in WSL.
  - Details are in doc 54 §4.
- **Enforced on GitHub (verified by negative tests):**
  - `protect-main` needs 1 approval from someone other than the last pusher;
  - workflow files cannot be pushed by the agent;
  - `gcp-candidate`, `aws-campaign` and `aws-publish` need the owner's approval, with prevent self-review on.
- **Working rules from now on:**
  - The owner merges in the browser.
  - The agent prepares workflow patches as text and the owner applies them.
  - Runs that need approval are dispatched by the machine account.
- **Open items:**
  - The PR #24 approvals have an indeterminate origin (doc 54 §4.5).
  - D3 and D4 are pending; D5 is a residual risk, not accepted.
  - The machine-account token is stored in plain text on the shared host.
- **Resumption sequence:**
  1. SIGN.R.
  2. SIGN.3-GH: a gated `candidate.yml` on hosted runners, adapted from the AWS templates.
  3. Remediation with equivalence: Synthea B, then HAPI 9 and DuckDB D.
  - Each step needs its own brief.
  - Independent gates, unchanged: G-14, S-02B, cost reconciliation.

## Boundary step 1 (2026-12-16): records PR

- **A24A-HIST:** merged as `3f9611c`.
  - Decisions are recorded in doc 05 and doc 53 §8.
  - The 131/132 correction is in doc 53 §2: one resource uuid, 27 measured against 26 reported.
- **Boundary direction:** doc 54, with release plan rows BOUNDARY-GH and EEF-PREC. A24A-SIGN.3 is
  redefined.
- **Next:** a minimal implementation path is presented to the owner. Each further step needs its own
  brief. Tokens, ruleset, environments, workflows, host and gate are unchanged.

## A24A-HIST (2026-12-16): historical EEF-scan findings classified (doc 53), draft PR

- **Merge:** A-27 merged as `7e63209`. Decisions are recorded in doc 05 (row "A-27 merge"); mandatory
  activities in release plan row A-27-REM.
- **Reproduction:** `python3 tools/eef/eef.py scan docs/evidence` on `git archive` trees of `00a0fde` and
  `7e63209` gives 132 findings at both. Set SHA-256 `73a7656d…`, identical.
- **Classes (per finding):** 0 confirmed exposure, 46 proven false positives, 86 non-sensitive
  identifiers, 0 inconclusive. Every matched value is explained by a named rule. Values are never
  published.
- **Historical versus current:** all 132 are in files from v0.1.0–v0.4.0; 0 come from later evidence.
- **131:** no recorded source. The hypothesis (unconfirmed) is the count without the v0.1.0 finding.
- **Proposals (not implemented):** a classified-baseline record; scanner precision notes for the EEF
  backlog.
- **Next:** owner review and merge authorization tied to the SHA.

## A-27 phase 1 (2026-12-16): static Synthea compatibility (doc 52), draft PR

- **Baseline:** v4.0.0 `0185c09e`. The release jar is hashed whole: `ed43c20a…`, equal to the pin.
- **FHIR core alone is not viable:** core 6.9.x is built against `hapi-fhir-base` 8.x and Java 17, and
  there is no 5.6.x backport.
- **Smallest sufficient HAPI:** 8.10.1. Candidate 8.10.3; contingency 8.12.1.
- **APIs:** 390 classified, 0 unknown. 3 are incompatible, all in Flexporter (moved FHIRPath classes, one
  file), and none is on the generation path.
- **FreeMarker is on the generation path:** clinical notes feed the exported records.
- **Critical:** 18 pairs, all addressed on paper by the candidate lines.
- **High:** 22 pairs need their own version decisions.
- **JRE:** 49 applicable CVEs with changelog or tracker evidence for `21.0.13.1+2-1~deb13u1`. The Dockerfile
  install is unpinned.
- **New blind spot:** ICU4J 69, not shaded.
- **Evidence:** `docs/evidence/a27-synthea-compat/` (11 files). Raw inputs are in
  `~/.cache/pdr-a24a-runs/a27_1/`.
- **ADR 0018** formalized as candidate only. A-26 phases 1.3–1.5 are recorded.
- **Next:** merge authorization for this PR. A24A-HIST stays the next activity, not started.

## A-26 phase 1.1 and 1.2 (2026-12-16): merge interrupted, corrections in PR #20

- The merge at `fcbb8dd` was interrupted: "ADR 0016" is already cited on `main` (doc 43, release plan
  A24A-EXT) for the preserved A-24a proposal. The HAPI 9 ADR is now `0017`; 0016 is reserved.
- D is approved only as the main candidate; C after a separate trust decision; B monitored.
- `archive_inventory`:
  - `completeness` (`complete`, `incomplete`, `rejected`) with structured reasons, propagated to
    `classify()` and the CLI;
  - `--strict` refuses structural gaps;
  - the CLI exits with code 2 on rejection;
  - CRC is checked only for the entries that are read (documented).
- Provenance: `superseded-sources.json` removed; it is replaced by the hand-written registry
  `docs/evidence/source-transitions.json` and the read-only checker `tools/checks/source_transitions.py`.
  Limit: registry and checker live in the same repository.
- Local proposals in `~/.cache/pdr-a24a-runs/a26_1_1/` (not started): the D ADR (candidate 0018, SG0–SG5
  order corrected), effort classification, Synthea brief, A24A-HIST.
- The merge needs a new authorization on the new head.

## A-26 phase 1 (2026-12-16): static DuckDB extension investigation (doc 51)

- Branch `duckdb-security-static-investigation`, one draft PR; no merge without authorization.
- A-25 phase 1.1 records incorporated (doc 50 §16). ADR 0017 records the HAPI 9 line as a candidate only.
- `tools/images/archive_inventory.py` refuses duplicate, ambiguous or unsafe entry names before reading any
  content, in outer and nested archives. The A-25 evidence is not republished; tool changes are declared
  in `docs/evidence/source-transitions.json` (phase 1.2).
- Results:
  - no official signed extension carries fixed OpenSSL or curl (1.5.6, 2.0.1 and the nightlies);
  - libpq is major 18 [M] and minor 18.3 [I]; CRoaring is 4.5.0 [I];
  - vendor-clean minimums: OpenSSL 3.6.5, curl 8.24.0, libpq 18.7;
  - DuckDB 1.5.6 has no way to trust a self-signed extension.
- Recommendation: D, a rebuild of the duckdb-python 1.5.6 package with httpfs, postgres_scanner and ducklake
  compiled in at their pinned commits, with only dependencies raised. C is the contingency, only after a
  separate trust decision. B is monitored.
- New: `tools/images/duckdb_static_evidence.py` with 8 tests, and evidence in
  `docs/evidence/a26-duckdb-static/`. Raw inputs are in `~/.cache/pdr-a24a-runs/a26_1/inputs` (52 files).


## A-25 phase 1 (2026-12-15): static HAPI FHIR Server investigation (doc 50)

- Branch `hapi-security-static-investigation`, one draft PR; no merge without authorization.
- Results:
  - historical Critical per artifact: v8.12.0-2 11 (KEV libbrotli1), v9.0.0-1 19, proto 10, rc1 3, rc2 2;
  - rc2's two Spring 6.2.19 findings have no open-source fix (last OSS 6.2.x is 6.2.19; fix only in 7.0.9+);
  - the JRE (Temurin 21.0.12.1 `.deb`) had 0 scanner matches, but OpenJDK advisories put it in range of two
    issues rated 9.1;
  - WAR inventory: 375 nested jars, 3 web assets missing from the SBOM, shaded code with unknown versions,
    native SQLite.
- Recommendation: an owner decision on the HAPI 9 line (ADR), then D2 (reproducible rebuild of the starter at
  `f92bae72`, Tomcat ≥ 11.0.25, no OTel agent, fixed JRE). E is the fallback.
- New static tools: `tools/images/archive_inventory.py`, `tools/images/hapi_static_evidence.py`, with tests.
- Evidence: `docs/evidence/a25-hapi-static/`.

## A-24b phase 1.1 (2026-12-15): PR #18 merged

- Merged as `bca92e1`; review notes in doc 49 §14.

## A-24b phase 1 (2026-12-15): static generator investigation (doc 49)

- Branch `generator-security-static-investigation`, one draft PR; no merge without authorization.
- Trust boundary: alternative 1, adopted temporarily. Alternative 2 + B is a candidate, not authorized.
- Results:
  - historical 17 Critical = 17 pairs, 5 advisories, 10 components, KEV 0;
  - FreeMarker 2.3.31 Critical (CVE-2026-84939) found statically;
  - the release jar was built one commit before the v4.0.0 tag;
  - `master-branch-latest` has the same dependencies, so no fixed release exists;
  - recommendation C, with acceptance criteria in doc 49 §12.
- Evidence: `docs/evidence/a24b-generator-static/`.
- Next (each needs a brief): phase 2 (build authorization); A24A-SIGN.R before any enablement; SIGN.3.

## A24A-SIGN.2.1 (2026-12-15): PR #17 merged

- Squash merge at `67d9450`, giving `73ce395`. `main` ci is green.
- Review findings, test reconciliation, the WSL interop observation and the boundary decision are in
  doc 48 §18.

## A24A-SIGN.2 (2026-12-15): operational trust of the Security Gate, offline (doc 48)

- Branch `security-gate-operational-trust-offline`, one draft PR; no merge without authorization.
- Implemented offline and tested with fixtures: B1 (stage records), A (authorization source), C (protected
  verifier package, not installed), B4 (OCI identity via the Engine API), D/B2 (protected strict trust 1.1),
  E/B3 (rollback state), F (pinned ssh-keygen), G (tool grants), H (summary CLI), SG5 integration.
- Owner decision: operational boundary **deferred** ("neutral now, decide later"). The agent is
  root-equivalent (docker, sudo), so root ownership alone protects nothing; alternatives in doc 48 §2.4 are a
  mandatory precondition of SIGN.3.
- Not done: installation, trust file, state, keys, enabling approvals, any container or cloud call.
- `docs/evidence/a24a-sign2/` published through `safe_publish`; `a24a-sign1/` unchanged.
- Next (each needs a brief): boundary decision; SIGN.3; A24A-HIST; A-24b.

## A24A-SIGN.1.3 (2026-12-15): PR #16 merged; B5 closed

- PR #16 was squash-merged as `36905c1` at head `30a4bc3a068eb075752a190cb6688a9666e40582`.
  - The tree is equal to the head and the history is linear.
  - Post-merge `ci` is green. The python job reports 1066 collected, 1055 passed, 10 skipped and 1 expected
    failure (EEF-18). The mandatory 150-file content check ran in the shallow checkout.
  - `images` was not run on `main`: it has no push trigger.
- **B5 is closed.** B1–B4 are open and go to SIGN.2.
- The origin of the protected set was reconciled: 142 files identical to the `eef-kit-v1.0.0` tag, 7 from
  EEF-17 and 1 (`cases.py`) = 150 files, 7 698 771 bytes.
- SIGN.2 minimum scope consolidated (outside the repository). SIGN.2 offline is now authorized.

## A24A-SIGN.1.1 / A24A-SIGN.1.2 (2026-12-15): PR #15 merged; S-02 integrity fix (offline)

- SIGN.1.1: PR #15 was squash-merged as `00a0fde` at head `1869647` (tree equal, history linear).
  - Post-merge `ci`: `terraform` and `checkov` green; `python` **red**.
  - The failing test was `test_s02b` S-02 integrity: its diff base `febfc42` is absent from CI's shallow
    checkout.
  - Mandatory blockers B1–B5 are carried to SIGN.2 (backlog A24A-SIGN.2). This includes the regression R4
    on the SG0/SG2/SG3 binding.
  - The 132 historical findings are pending classification (A24A-HIST).
- SIGN.1.2 (doc 47), branch `ci-s02-integrity-offline`:
  - `tools/checks/protected_set.py` and the manifest `tests/fixtures/s02_protected.sha256` (150 files,
    hashes traced to the kit tag, EEF-17 records and `S02_GATE_DIFF`).
  - The mandatory content check runs without history.
  - The complementary history check is not applicable without `febfc42`.
  - 21 adversarial tests.
  - Reproduced in shallow and full temporary clones.
- **Not done:** B1–B4, SIGN.2, SIGN.3, A-24b. Approvals stay disabled.
- **A manifest change needs explicit review:** a PR can change it together with the files (doc 47 §5).
- Next: owner review and an explicit merge authorization. After the merge, check that `ci` on `main` is
  green, which closes B5. Then the cost reconciliation, possible after 2026-12-15T23:13Z.

## A-24a-R3.1 / A24A-SIGN.1 (2026-12-15): PR #14 merged; signed authorizations (offline)

- R3.1: PR #14 was squash-merged as `f5a6575` at head `eb72347` (tree equal).
  - Post-merge `ci` green; `images` not run on `main`.
  - The static review found no improper execution path now. Limits exploitable only after enablement
    became A24A-SIGN requirements R1–R6.
- SIGN.1 (doc 46):
  - The gate is at 1.1.0. Signed contract `pdr.signed-authorization/1.0`, canonical bytes, verification
    with `ssh-keygen -Y verify` in an isolated environment.
  - Trust configuration outside the clone (`/etc/pdr-security-gate/trust.json`, root-owned). It is
    **absent**, so every signed check blocks.
  - SG5 returns `ApprovedImage` (ID and platform). Callers pass `--platform` and `--pull=never`. SG5
    blocks without an authorization source and a manifest resolver (SIGN.2).
  - Tool images need the trusted policy plus a per-action grant (all empty today).
- **Approvals stay disabled.** No owner key was created or used. Test keys are disposable and deleted.
- Next, each needing an explicit brief:
  - SIGN.2 (authorization source and manifest resolver);
  - SIGN.3 (owner key and root-owned trust configuration, doc 46 §8);
  - A-24b static phase;
  - cost reconciliation after 2026-12-15T23:13Z.

## A-24a-R2.1 / A-24a-R3 (2026-12-14/15): PR #13 merged; preventive security gate (offline)

- R2.1: PR #13 squash-merged as `febfc42` at head `04a460c` (tree equal); post-merge `ci` green; `images`
  not run on `main` (no push trigger; the old manual run would have built every image).
- R3: `tools/security/gate/` (SG0 acquisition, SG1 pre-build inspection, SG2 controlled build, SG3 image
  archive without execution, SG4 approval verifier, SG5 pre-execution check), policy
  `tools/security/gate/policy.json` read from the trusted commit, `guard.py` wired into every project
  entry point that starts a container, builds or loads host extensions; unwired paths refuse
  (`exec_paths.json`, tripwire in CI). **Approvals are disabled**: nothing can run through the gated
  entry points today (equivalence campaigns, reference functional verify, S-02 catalog, image builds).
- `reference_env.py verify --static [--image-archive]` replaces the functional verify for preflights
  (no container); functional verify is behind SG5 (blocked).
- `images` workflow: explicit states; builds only in `build_authorized` (never today). Green is never
  an approval.
- Containerd image store on this host: image ID = OCI index digest (doc 45 §4).
- Next: owner decision on the approval signing mechanism (doc 45 §6) before any authorization; GCS path
  proposal (doc 44 §2); cost reconciliation after 2026-12-15T23:13Z.

## A-24a / A-24a-R1 / A-24a-R2 (2026-12-14): extension packaging blocked; independent deliveries

- A-24a packaged ducklake, postgres_scanner and httpfs (DuckDB v1.5.6) in the pipeline image. The
  separate scan of their compiled components (OpenSSL 3.6.0, curl 8.17.0) found 18 Critical / 61 High:
  **gate failed, no exception** (owner, A-24a-R1). The candidate had already run (build with
  INSTALL/LOAD, level A, two isolated rounds, supply-chain hash run): recorded as a process deviation,
  results diagnostic only (doc 43 §3).
- R1 investigation (static only): 9 CONFIRMED, 1 unknown, 8 N/A-DEMONSTRATED, 0 KEV; libpq 18.3 from the
  official manifest (unidentified in the binary), roaring pending; DuckDB 2.0.1 still 11 Critical
  (doc 43 §4).
- R2: `a24a-full-preserved` = `runtime-supply-chain-offline` = `c307195` (local, not published).
  `a24a-independent-offline` from `e25b941` carries only: A-23.1 records, the offline checkpoint
  comparator (not in the campaign), `tools/security/scan_compare.py` (artifacts only), docs 43 and 44.
- Local images: `pdrgcp/pipeline:a24a-baseline` (97a059d6), `pdrgcp/pipeline:a24a-candidate`
  (8845eb1c, blocked); `0.3.0-local` points to the baseline as a preventive measure, not an approval.
- Do not run: the candidate; equivalence opt-ins; `PDR_S01_PYTHON` tests (they `LOAD httpfs`).
- Next: A-24a-R3 preventive gate proposal (doc 44 §1); GCS path without httpfs (doc 44 §2).

## A-23.1 (2026-12-14): review and merge of PR #12

- Preflight equal to the A-23 close (main `e1231dc`, PR #12 CLEAN at `71a9909`, 4 checks green, no thread,
  ruleset without bypass, kit tar `70718580…`, adapter 1.0.1, `reference_env.py verify` rc 0).
- Review: adversarial set = 14 scenarios (10 divergent, 2 equivalent, 2 inconclusive); an earlier
  report's "3 equivalent" was a reporting error (ADV-CDC-10 covers instance values and row order).
  "667 changes" is derivable from the evidence (101 993 events − 101 326 snapshot rows). Normalizations:
  upstream orders current state by `_lsn desc, _seq desc`, not `_commit_ts`; LSN ranks keep order and
  watermark. Gap recorded: `operational-tables` reduces `bronze._cdc_state` (the CDC checkpoint) to
  schema + count; addressed in A-24a. Operational tables = structural equivalence only; 11 empty tables
  = weak evidence.
- Suite 909 with every opt-in: 908 OK + EEF-18 expected failure (the venv-control test, which needs
  `PDR_EQ_REFERENCE_PYTHON`, passed in its own run). K1–K9 pass. Docker inventory unchanged.
- Squash merge with head match: `e25b94124dd6069be5c502d0720f0fc1b3a89f0e` (20:53:38Z), tree equal to
  `71a9909`, linear; `ci` and manual `images` green on `main`. No commit added, no other PR.

## A-23 (2026-12-14): offline functional-equivalence matrix 0.5-02 (PR open, not merged)

- A-22.1: PR #11 squash-merged as `e1231dc`. Branch `equivalence-matrix-offline` from `e1231dc`.
- Block A: `tools/equivalence/reference_env.py` rebuilds clone, suite, reference image
  (`pdreq-reference:v3.10.0`, Python 3.12.16, `reference-requirements.lock` with hashes), DuckDB
  extensions and the venv control under `~/.cache/pdr-equivalence` (or `$PDR_EQ_ROOT`); `run.py` uses
  the image by default. CI: manual workflow recommended, not created (doc 42 §2.2).
- Block B/C: `pipeline.py` (per-side legacy Postgres + catalog on internal networks), `extract.py`,
  `matrix.py`, `matrix_spec.json`, row rules (`load-operational-columns`, `lsn-ordinal`,
  `operational-tables`), `adversarial_cdc.py` (14 scenarios).
- Results (doc 42 §4–5): 2 rounds × 19 cases equivalent; harness 12 equivalent + 1 inconclusive with
  the same Python on both sides; 30 rows: 8 equivalent locally, 18 blocked, 1 inconclusive, 1 not
  executed, 2 not applicable; verdict not shown equivalent.
- Finding: upstream downloads DuckDB extensions at run time; without NAT the GCP runtime needs them
  packaged (decision pending).
- Synthea: no dataset with verifiable provenance; the owner's original checkout was not read.
- Tests 909 (869 + 1 + 39). Kit and adapter unchanged. Next: owner review of the PR.

## A-22 (2026-12-14): offline functional-equivalence harness 0.5-01 (PR open, not merged)

- A-21.3: PR #10 squash-merged as `89d69d9` (head-match on `7a6dc25`); post-merge CI and `images` green.
- Branch `equivalence-harness-offline` from `89d69d9`. Baseline v3.10.0 `659ffa0` from a read-only
  shallow clone outside the repositories (archive sha256 `25855e9f…`); reference venv Python 3.12 with
  upstream's pinned requirements; SQL on FHIR suite staged at `0821b673`.
- `tools/equivalence/`: states and verdict, comparators, normalization rules, provenance, contract
  `pdr.equivalence/1.0`, isolated execution, runner, inventory (30 rows), adversarial scenarios (30).
- Local run (doc 41 §9): 12 equivalent, 0 divergent, 1 inconclusive (`git` absent in runtime image),
  8 not executed, 11 blocked, 2 not applicable; verdict not shown equivalent; repeat run identical.
  Real finding: the image lacks upstream's `.dockerignore` (binary tree difference, declared rule).
- Tests 869 (798 + 71). Kit and adapter unchanged. 0.5-02 not done. Next: owner review of the PR;
  0.5-02 needs its own brief (local Postgres campaign; HAPI and generator blocks stay).

## A-21.2 (2026-12-13): integration of the A-21.1 adjustments

- PR #9 squash-merged by the owner as `af00aaa` (22:59:48Z) from head `2d37274`; `bdc49b5`
  (A-21.1) was pushed afterwards and stayed on `pre-g14-hardening` (kept).
- `a21-1-integration` from `main`: cherry-pick of `bdc49b5` (identical diff and tree), then the
  A-21.2 commit: `recover()` for interrupted two-step publications, unambiguous `.old-*` naming
  after an exchange, fallback documented as non-atomic, +150 owner handover, FinOps figures
  (doc 39 §13).
- Tests 798 (796 + 2). Kit and adapter unchanged. Draft PR first, ready only after checks and review.

## A-21.1 (2026-12-13): acceptance review of PR #9

- Preflight: `main` `d468ed8`, PR #9 open at `2d37274`, CLEAN, no threads; A-20.1 record identical.
- Adjustments in PR #9 (doc 39 §12): atomic `RENAME_EXCHANGE` swap with fallback, restore of the
  previous version on post-swap mismatch, `O_NOFOLLOW` reads, traversal test; bystander-process
  test; audit `verified`/`not_verified`/`cleanup_claim`/`follow_up`; conservative writer match
  (name; `writer_restarted`), deadline = min(180 s, time left − cleanup need).
- Docs: corrected schedule, watcher dependence table, minimal IAM validation plan, FinOps review,
  offline activity proposal (doc 39 §12); doc 40 decisions revised (§20).
- One owner-rejected tool call had already written its changes; kept on the owner's answer and
  tested.
- Tests 796 (789 + 7: one replaced, eight added).

## A-21 (2026-12-13): offline hardening and pre-G-14 review (PR open, not merged)

- Branch `pre-g14-hardening` from `main` `d468ed8`. `589a7e9` = A-20.1 record (cherry-pick of
  `06a42b2`, identical diff; branch `docs/a20-1-close` kept until integration).
- A201-F1 `tools/security/safe_publish.py` (staging outside the tree, full verification, publish
  verified bytes, atomic swap); A201-F2 `tools/s02b/isolation.py` (process groups, deadlines,
  cooperative then forced stop, late results discarded, no orphans); A201-F3
  `tools/s02b/post_cleanup.py` (owner as audit identity; audit-complete / -incomplete / -failed);
  PG-WAL-01 `tools/s02b/stop_confirm.py` (name + pid + two fresh stable samples, 180 s, escalate).
- M09 in scope at lowest priority (`collectors.m09_allowed`); matrix cost aligned to 0.000225 [E].
- FinOps: `cost/ledger.json` `methodology` + `manual_observations` (BRL 0.001592 on 2026-12-12,
  preliminary, unattributed, not converted, no file).
- Docs: 39 (definitive runbook §8, identities §7, stop and emergency options §5, effort §10),
  40 (G-14 proposal, decisions §20). Permission names could not be re-read online in this session:
  classified [D, recorded] or [verify].
- Tests 789 (737 + 52). Kit 1.0.0 and adapter 1.0.1 unchanged. No cloud call, no cost.
- **Next:** owner review of the PR and of doc 40; G-14 not authorized; reconciliation of earlier
  costs not before 2026-12-15T23:13Z.

## A-20.1 (2026-12-13): EEF-19 + EEF-20 accepted; PR #8 integrated

- PR #8 was squash-merged by the owner as `d468ed87ef86ea894dd9372b8d41154889d035c6` at 22:23:19Z,
  before the A-20.1 brief arrived. Tree `baa35ac` == tree of the reviewed head `42a0664`; parent
  `94ffa0b`; linear history. `7e43caf` content is in it (cherry-pick `0e1150f`, identical diff).
- Review on `main` (doc 38 §10): S-01 fix accepted; EEF-19 and EEF-20 accepted for offline use;
  findings A201-F1 (post-generation report check), A201-F2 (cancellation wiring), A201-F3
  (post-cleanup reads as owner) required before any authenticated use.
- Checks: ci (push) and manual `images` green on `d468ed8`; check16 items 2–4, 6, 7, 9–11, 14–16
  pass, item 8 passed once the manual run finished, items 1, 5, 12, 13 reviewed. Suite 737: CI mode
  731 passed + 5 skips + 1 expected failure; DuckDB 1.5.6 with and without `pytz`: 736 passed +
  1 expected failure, 0 skips. K1–K9 pass; kit tar `70718580…`; adapter 1.0.1; 0 findings in
  check_repo, check_provenance, IAM, Terraform policy, workflows; scan 0.
- PG-WAL-01: 18.8 min is a hypothesis; 65 % is not a proven guarantee; stop confirmation and
  stop-failure path defined (doc 38 §10.3). Guard observe/simulate, `executed: false`.
- M09: recommended at lowest priority (no new permission, about USD 0.000225 [E]); decided at G-14.
- FinOps: USD 0.245 [E]; unknown-price components listed; never free; no billing query.
- This record is a local commit on `docs/a20-1-close` (not pushed: no other PR authorized). Local
  branches kept: `docs/a19-1-close`, `docs/a20-1-close`, `eef19-20-offline`, `eef-17-sanitization`.
- **Next activity:** pre-G-14 operational review (doc 38 §10.6), not started; G-14 not authorized;
  costs of G-08/S-01/S-02 pending (not before 2026-12-15T23:13Z; never zero).

## A-20 (2026-12-13): EEF-19 collectors, EEF-20 sanitization, A-19.1 record (offline)

State: branch `eef19-20-offline` from `main` `94ffa0b`; **one PR to `main`, not merged**. No cloud
call, API, identity, permission, billing query or cost. Kit 1.0.0 unchanged (`eef/` and `dist/`
diff empty; tar `70718580…`; K1–K9 pass). Adapter `eef.providers.gcp` stays 1.0.1 (collectors
live in `tools/s02b/`).

- A-19.1 record: local commit `7e43caf` cherry-picked as `0e1150f` (same content). Branch
  `docs/a19-1-close` kept until this PR is integrated.
- S-01 failure: root cause `duckdb_logs()` TIMESTAMPTZ → Python needs `pytz`; the client swallowed
  the error. Fix `1552a55` (cast in SQL, `dump_errors` reported, test asserts it). DuckDB 1.5.6 suite
  green with and without `pytz`. Stays an S-02B entry check (doc 36 §8).
- EEF-19: collectors M01–M14, bounded read-only client (pagination, timeouts, bounded retries,
  backoff, 401/403/404/429/5xx, incomplete bodies, cancellation, deadline), Google API vs
  PostgreSQL sources kept apart, independent verification, post-cleanup "unverified" never
  "absent". `LiveTransport` refuses to be built (G-14).
- EEF-20: `tools/security/evidence_sanitizer.py`, the only writer for S-02B evidence; fail safe;
  consistent pseudonyms; EEF-17 regression; committed campaign evidence scanned clean.
- PG-WAL-01: guard inputs with metric age and staleness; time budget 18.8 min [H]; finding: stop
  the writer at `stop_new_activity` (cleanup line alone does not fit at 8.1 GiB/h). Runbook updated.
- Identity: keyless evidence SA, custom role `pdrS02bEvidenceReader` (9 read permissions)
  recommended, predefined viewers as fallback; billing reads stay with the owner. Proposal only.
- Simulated campaign `docs/evidence/s02b-offline/simulated-campaign/`: 13 checkpoints, injected
  failures, sanitized, deterministic, K1–K9 pass.
- FinOps: worst case USD 0.245 [E] (envelope USD 0.50 proposed, not authorized); other API reads
  [P], never zero.
- Tests: 737 = 682 + 55 (20 EEF-20, 35 EEF-19); CI mode 5 skips, 1 expected failure (EEF-18); with
  DuckDB 1.5.6: 0 skips.
- Pending: G-14 (not authorized), M09 grant decision, kit 1.1.0 proposal for EEF-20 capabilities,
  EEF-18 (kit 1.0.1), costs of G-08/S-01/S-02 (not before 2026-12-15T23:13Z; never zero).

**Next:** owner review and merge decision on the A-20 PR; then the S-02B runbook final review
(resumption step 3) and the G-14 request (step 4), each with its own brief.

## A-19.1 (2026-12-13): EEF-17 accepted; PR #7 integrated

- PR #7 was squash-merged by the owner as `94ffa0b34f719de7ac4a87e2ec7379c3540fb4f9` at
  21:47:36Z, before the A-19.1 brief arrived; the acceptance review ran on the integrated tree.
  Tree of `94ffa0b` == tree of the approved head `be50aa1`; parent `d3b731b`; no merge commit.
- Review: check16 items 2–4 and 7–16 pass (protect-main: deletion, non-fast-forward, pull
  request, required python/terraform/checkov/images, 0 bypass actors); items 1, 5, 12, 13 manual
  and reviewed. Item 6 (suite with DuckDB 1.5.6): 1 error in
  `test_credential_guard...test_http_log_is_redacted_before_disk_and_nothing_leaks` (HTTP log
  file not written) with a fresh scratch venv; reproduced identically at the parent `d3b731b`, and
  A-19 touches no S-01 code: environmental, not a regression. The other 681 tests ran with no skip.
- Scope: only the five authorized files changed among the preserved evidence, plus the two
  `SANITIZATION.json`; the records hold no exposed value (rules give 0 residual matches; scan 0
  findings). CSV and SVG outputs byte-identical; retro `cec.json` differ only in `provenance`.
  `test_s02b` guard: changes allowed only for the seven EEF-17 paths.
- After merge: ci (push) and manual `images` green on `94ffa0b`. Suite 682 (676 passed, 5 CI-mode
  skips, 1 expected failure EEF-18). Kit 1.0.0 tar `70718580…`, K1–K9 pass. Adapter 1.0.1 is
  outside the kit. No tag or release; v0.4.0 stays Latest.
- Residual exposure: history, tags, release source archives and the PR #7 diff keep the values;
  no rewrite authorized.
- Decision A-19.1: EEF-20 (sanitization rule for new evidence) is a mandatory entry requirement
  for S-02B, implemented in the next EEF-19 PR.
- This record was prepared as a local commit only: A-19.1 allows no other PR and `main` accepts
  changes only through a PR. The owner decides how to integrate it.
- Pending: EEF-18 (kit 1.0.1), EEF-19 + EEF-20 (next, own brief), G-14 not authorized, costs of
  G-08/S-01/S-02 pending (not before 2026-12-15T23:13Z; never zero).

## A-19 (2026-12-13): EEF-17 remediation, option A

State: branch `eef-17-sanitization` from `main` `d3b731b`; **one PR to `main`, not merged**. No
cloud call, resource, API, permission, budget or cost. Kit 1.0.0 unchanged (`eef/` shared parts
and `dist/` untouched; `package.py --check` gives tar SHA-256 `70718580…`; K9 passes).

- Five files redacted in the current tree (doc 37 §4): G-08 `cleanup.log`,
  `gcloud-journal.jsonl`, `iam-snapshot.json`; S-02 `cleanup.log`, `gcloud-journal.jsonl`.
  Placeholders `<operation-id>`, `<resource-uuid>`, `<caller-ip>`; 20 replacements on 18 lines;
  line counts unchanged; JSON still parses; every non-string field identical to the original.
- Records `docs/evidence/v0.3.0/g08/SANITIZATION.json` and `docs/evidence/v0.4.0/s02/SANITIZATION.json`
  (original SHA-256 at `d3b731b`, new SHA-256, counts per rule, reason, scope). Tool
  `tools/evidence/sanitize_eef17.py --check` verifies them.
- Retrospective outputs regenerated; redacted files are `derived` sources citing the original
  SHA-256; adapter `eef.providers.gcp` 1.0.1. CSV and charts byte-identical.
- Tests: 682 (671 + 11), 1 expected failure (EEF-18), 5 CI-mode skips; `test_s02b` scope guard
  allows exactly the seven EEF-17 paths.
- History, tags `v0.3.0`/`v0.4.0`, their archives and release pages still carry the values.
- Still open in EEF-17 (optional): repository sanitizer rule for future evidence.
- Not authorized: merge of this PR, tag, release, G-14 / authenticated S-02B, any cloud operation.
  Costs of G-08, S-01 and S-02 still pending (not before 2026-12-15T23:13Z; never zero).

**Next (resumption sequence):** owner review and merge decision on the A-19 PR; then step 2,
EEF-19 collectors offline (its own brief).

## A-18 (2026-12-13): PR #6 merge and session close

- PR #6 (A-17) squash-merged into `main` under A-18 (the squash commit is the first `main`
  commit after `b232b6d`). Before merge: required checks green, check16 with no failure, no
  open review thread, `eef/` and `dist/` unchanged. After merge: CI and a manual `images` run on
  `main`.
- Tests at merge: 671 (617 baseline + 54 A-17), 1 expected failure (EEF-18 by design), 0
  failures; 5 skips in CI mode only (need `PDR_S01_PYTHON`, DuckDB 1.5.6).
- Case state (S-02, unchanged): C03 failed, C12 revocation time not measured, C13 not verified.
  S-02B design ready (doc 36); Cloud SQL behaviour of variants B/C and connector propagation
  remain hypotheses.
- PG-WAL-01: guard in observe/simulate only; thresholds 50/65/80% disk, 1/2 GiB inactive slot,
  90/45/20 min measured time to the 80% line; limits: the 4.05 GiB/h rate is one loop only,
  extrapolation is hypothesis, disk-full behaviour unknown, real disk usage needs Monitoring.
- Kit `eef-kit-v1.0.0` unchanged: tar SHA-256 `70718580dc69b2d28c3659f6094426a7eb27850d141d4e6fcf8534206805e7ad`.
- Decisions: EEF-17 **option A** (sanitize current tree, provenance record, no history rewrite);
  EEF-18 fix only in a future kit 1.0.1; EEF-19 collectors to implement offline.
- Pending: G-14 (authenticated S-02B); USD 0.50 S-02B envelope (proposal, not authorized);
  costs of G-08, S-01 and S-02 (reading not before 2026-12-15T23:13Z and after the December
  close; never zero).
- Blocked as before: S-03, HAPI deployment (rc2 Criticals), generator, bootstrap, WIF, C1,
  v0.5.0, kit 1.0.1; no IAM Deny/org policy (no organization); no SA or HMAC keys.
- Multicloud: AWS EEF in progress independently; Azure waits for GCP or AWS completion.
- One session per repository; sequential PRs.

**Resumption sequence (next session):**
1. EEF-17 remediation (option A, doc 37 §2).
2. EEF-19 collectors, offline.
3. Final review of the S-02B runbook (doc 36 §8).
4. Request G-14.
5. Authenticated S-02B, only after authorization.
6. Evidence consolidation and backlog resumption.

## A-17 (2026-12-13): S-02B, PG-WAL-01 and EEF integration, offline preparation

State: branch `s02b-wal-offline` from `main` `b232b6d`; **one PR to `main`, not merged**. No
cloud call, resource, API, permission, budget or cost. Kit 1.0.0 unchanged (`eef/` diff empty;
tar SHA-256 `70718580dc69…` re-verified; K9 passes).

- `tools/s02b/`: error classifier (infrastructure vs authentication vs authorization vs object
  errors), C03 privilege evaluation (variants A/B/C, recursive memberships), C12 revocation
  driver and evaluator (health gate, control proxy, confirmed denials), C13 slot removal (fixed
  order, no forcing), PG-WAL-01 guard (observe/simulate only), `pdr.cec/1.0` builder, synthetic
  run, estimate, collection matrix (proposal), local drill.
- Local drill [L] on the pinned postgres:16 image (container removed): variant B passes, the
  Admin-API imitation fails; slot errors 42704/42501/55006 classified; NOREPLICATION refuses the
  existing session's next decoding call. Found and fixed: libpq authentication errors without
  SQLSTATE. Cloud SQL behaviour remains hypothesis.
- Docs: 36 (reconciliation, design, thresholds, EEF mapping, matrix, finance, runbook,
  sequencing), 37 (EEF-17 options, EEF-18 regression case). Backlog: S-02B/PG-WAL-01/EEF-13
  prepared, EEF-17/18 updated, EEF-19 (authenticated collectors) proposed.
- Tests: 671 (617 + 54 new); one expected failure (EEF-18, by design); 5 CI-mode skips as before.
- Owner decisions pending: G-14 for S-02B (envelope USD 0.50 [proposal], new APIs monitoring and
  logging, new evidence SA and viewer roles); EEF-17 option A or C; EEF-19.
- Costs of G-08, S-01 and S-02 stay pending; next reading not before 2026-12-15T23:13Z.
- Nothing else authorized: authenticated S-02B, S-03, bootstrap, WIF, C1, v0.5.0, kit 1.0.1.

## A-16 / A-16.1 (2026-12-13): EEF accepted; kit 1.0.0 publication

State:
- PR #4 (A-15) was squash-merged by the owner as `622cbbc`. Its tree is identical to the approved
  head `e4ca6b8`, and `main` has no merge commit.
- A-16 stopped because `images` was not a required check; the owner then added it.
- The ruleset `protect-main` is active with no bypass, and requires `python`, `terraform`,
  `checkov` and `images` (strict, GitHub Actions app), pull requests with 0 approvals, and
  resolved threads. Deletion and non-fast-forward are blocked.
- ADR 0015 is **Accepted**.
- The incident assessment (doc 31, A-16.1) found low-sensitivity metadata only. It does not block
  the publication. Owner decision pending on EEF-17.
- Kit 1.0.0 is unchanged since A-15: tar SHA-256 `70718580dc69b2d28c3659f6094426a7eb27850d141d4e6fcf8534206805e7ad`, re-verified on `main`.
- Publication of tag `eef-kit-v1.0.0` follows the documentation PR (`docs/eef-release-acceptance`).
  The release page and local memory record its outcome. No extra PR for that.
- AWS/Azure handoff: doc 35. AWS EEF work is in progress independently and is reconciled with the
  kit there (doc 35 §7). Azure starts only after GCP or AWS is complete.
- Open:
  - EEF-11 (live collectors, not authorized);
  - EEF-12 (PNG/PDF, icons);
  - EEF-13 (PG-WAL-01 metrics);
  - EEF-14 (process extension);
  - EEF-16 (adoption);
  - EEF-17 (incidents, owner);
  - EEF-18 (kit 1.0.1 IPv6 false positive).
- Costs of G-08, S-01 and S-02 stay pending. Do not read them before 2026-12-15T23:13Z.
- Nothing else is authorized: S-02B, PG-WAL-01, S-03, bootstrap, WIF, C1, v0.5.0.

## A-15 (2026-12-13): EEF final review and stabilization, offline

State: PR #3 (A-14) was squash-merged by the owner as `3db0f9a`. Branch `eef-offline` was
updated over it by a merge commit (no history rewrite) and carries the A-15 work in **one new PR**
to `main`, **not merged**. ADR 0015 stays **proposed**; the owner decides final acceptance.

- Shared parts neutral: no GCP name, path or currency assumption in core, templates or
  conformance. Minimal synthetic `aws-minimal.json` and `azure-minimal.json`, plus example styles,
  validate and render with the same core.
- `eef/GOVERNANCE.md` defines four versions (contract `pdr.cec/1.0`, kit `1.0.0`, adapter
  `ADAPTER_VERSION`, application `v0.x`), change classes, migration, `eef.lock`, divergence
  detection and fix propagation. Conformance **K9** fails on edited or added shared files.
- Kit 1.0.0 (unpublished; digest superseded): tar SHA-256 `70718580dc69b2d28c3659f6094426a7eb27850d141d4e6fcf8534206805e7ad`, 64 files plus README and
  manifest. Includes `eef/LICENSE` and `eef/GOVERNANCE.md`. It was validated isolated: `env -i`
  with an empty HOME, and a `--network none` container with only the kit mounted. Tested on
  Python 3.12, 3.13 and 3.14.
- Sanitizer hardened. A scan that cannot be proven blocks publication. Doc 31 gains
  INC-2026-12-13-01 (resource ids in evidence) and -02 (caller IP in G-08 evidence), with values
  not repeated and history not rewritten. Owner decision pending on the originals (EEF-17).
- Checkpoint runner: private context per attempt; abandoned threads recorded; optional process
  isolation. Lifecycle cleanup unchanged.
- Images change detection: `tools/workflows/image_inputs.py` taken from the base commit,
  `--no-renames`, fail-safe build.
- Tests: 6xx (see WORK_LOG). Checks: repo, provenance, IAM, Terraform, workflows, EEF
  conformance K1–K9, dictionary, kit, evidence scan, all 0 findings.
- Next, for the owner:
  - review the new PR and decide ADR 0015;
  - decide the kit publication proposal (`eef-kit-v1.0.0`, EEF-15) and the incident follow-up
    (EEF-17);
  - make `images` required in the ruleset if wanted.
  - Nothing else is authorized.

## A-14 (2026-12-13): Experimental Evidence Framework, offline

State: branch `eef-offline` from `main` `024d9ee` (v0.4.0, released
https://github.com/matheusjo83/payer-data-readiness-gcp/releases/tag/v0.4.0). One PR to `main`,
**not merged** (merge, tag and release need the owner). ADR 0015 **proposed**. Spec: doc 34.

- `eef/` is split into contracts, core (standard library only), templates, fixtures, providers
  (`gcp` reference, `_template`) and conformance. `tools/eef/eef.py` is the CLI;
  `tools/eef/package.py` builds the transfer kit (`dist/eef/KIT-MANIFEST.json` committed).
- **Premise (A-14 complement):** the EEF must be adoptable later by the AWS and Azure projects
  without GCP dependencies; GCP is the first reference implementation, not a universal
  architecture; no change to the AWS or Azure repositories; no operational or financial scope
  added.
- Retrospective reports in `docs/evidence/eef/retro/{g08,s01,s02}/` (regenerate with
  `SOURCE_DATE_EPOCH=<epoch in their MANIFEST> python3 tools/eef/eef.py retro all`; a test
  compares bytes). Originals untouched.
- S-02 stays: C03 failed, C12/C13 not measured, Monitoring and audit not collected, costs pending.
- `images` workflow now reports on every PR (docs-only PRs end without building). Ruleset not
  changed: recommendation in doc 34 §13 for the owner.
- Tests: 564 (480 baseline + 84 EEF). Checks: repo, provenance, IAM, Terraform, workflows, EEF
  conformance, dictionary, kit, evidence scan, all 0 findings.
- Next, for the owner: review ADR 0015 and the PR; apply the ruleset recommendation if wanted;
  definitive reconciliation after 2026-12-15T23:13Z. Nothing else is authorized (S-02B,
  PG-WAL-01, S-03, bootstrap, WIF, C1, live collectors, v0.5.0).

## Earlier state

Last verified state: 2026-12-12 (Claude Code, Opus 5.5) — eighth brief (A-11), branch
`v0.4.0-offline`. Offline work for A-11 is in doc 33:

- token limit 3 225 s;
- guard bypasses;
- multipart verdict;
- multiset tests;
- inventory matrix;
- HAPI rc2 with its regression;
- ADR 0014 accepted as direction (`PDR_SHIM_PROFILE=s03`);
- S-02 tooling `tools/s02/`;
- reconciliation recorder `tools/cost/reconcile.py`.

HAPI regression, original v8.12.0-2 vs rc2 (doc 33 §6.5, evidence
`docs/evidence/v0.4.0/hapi/regression/`) [M]:

- run 1: 560/560 vs 559/560. The one difference is the provider check "export jobs: restart"
  (Binary count 2 after a 60 s wait), the race upstream documents.
- 28 fresh preparations (8 + 20): 175/175 on all. Transient export copies were seen on both
  images (9/14 original, 11/14 rc2).
- Restart check: original 16/16, rc2 15/16.
- Spring negative probes on rc2 (§6.5.1): no SSE or XSLT response.
- Criteria, datasets and timeouts are unchanged. HAPI stays blocked for deployment.

Release: PR #2 (v0.4.0-offline → main) stays open, not merged, until the reconciliation, S-02
and the ledger are done (A-11 §12, complement §3). Before merging:

- run `tools/release/check16.py --s01-python <venv with DuckDB 1.5.6>` on the final head;
- the release notes are `docs/collaboration/release-v0.4.0.md`.

`main` has no branch protection; that is the owner's decision.

Work done while waiting (2026-12-12):

- intermittent `pdr-step` output detection fixed (stat snapshot);
- S-02 rehearsed offline (doc 33 §8.6): budget before the instance, fail closed; cleanup and
  watcher tests against a fake gcloud;
- 16-point check script;
- release notes draft;
- second batch of fresh HAPI samples: 20/20 at 175/175 (doc 33 §6.5).

A-13 (2026-12-13): squash merge of PR #2 and v0.4.0 release authorized. The release notes are
`docs/collaboration/release-v0.4.0.md`, organized as: implemented offline, validated
authenticated, partial, hypotheses, blocked, costs.

- The definitive reconciliation stays pending: not before 2026-12-15T23:13Z and after the
  December close.
- HAPI stays blocked.
- Planned, none authorized: S-02B, PG-WAL-01, S-03, bootstrap, C1.
- **Next priority: Experimental Evidence Framework, offline, under its own brief (not
  started).**
- The owner confirmed in the console that the `pdr-s02-spike` budget is gone (2026-12-13T00:29Z).

A-12 (2026-12-13):

- S-02 is classified **operationally concluded, partial technical validation**: 7 passed,
  3 observed, 1 failed (C03), 2 not measured (C12, C13). Not reclassified.
- Backlog (docs/04-release-plan.md), none authorized:
  - S-02B, complementary campaign (doc 33 §8.9);
  - PG-WAL-01, WAL guardrail and watchdog (§8.8);
  - EEF-00, evidence framework requirements only (§8.10);
  - 0.4-06, definitive reconciliation after 2026-12-15T23:13Z and the December close.
- `main` is protected by the active ruleset `protect-main`, with no bypass actors. The classic
  protection API reports "not protected"; check16 now reads the rulesets.
- No merge, tag or release without the owner's explicit confirmation.

S-02 ran 2026-12-12, 23:19–23:53Z, and is cleaned up (doc 33 §8.7; evidence
`docs/evidence/v0.4.0/s02/`). C12's revocation time and C13 were not measured; repeating them
is a new campaign and the owner's decision. G-08 and S-01 have a provisional reconciliation (no
charge seen, definitive cost pending); next reading not before 2026-12-15T23:13Z and after the
billing period closes. The owner checks in the console that the `pdr-spike` budget is gone.

Merge of PR #2 still needs (owner, A-11 provisional decision):
- effective `main` protection, confirmed;
- CI and images green;
- the 16-point check on the final head;
- no new material blocker.

**Next (superseded):** read-only reconciliation **at or after 2026-12-12T22:42Z**, with figures read by the
owner from Cloud Billing Reports (doc 33 §9). Then evaluate the S-02 release conditions (A-11
§3.2). Run S-02 only if all are met; if the reconciliation is incomplete, ask the owner first.
S-02 runs with `tools/s02/` (deadline watcher first, 2 h window including cleanup).

Still blocked:

- HAPI for deployment (2 Spring Criticals; individual exceptions are the owner's decision);
- S-03 authenticated;
- bootstrap;
- real WIF;
- C1.

Previous state (A-10):

Last verified state: 2026-12-11T23:25Z (Claude Code, Opus 5.5) — seventh brief (A-10), branch
`v0.4.0-offline` (pushed; no PR; not integrated into main). Done offline: incident register
(doc 31: published spike project id, partial token display), credential guard and S-01 client
controls, token renewal (`runtime/pdr_step/credentials.py`), multipart cleanup
(`lifecycle/pdr_lifecycle/multipart.py`, wired into cleanup, watchdog report-only), bulk-delete
probe, HAPI investigation and derived prototype (KEV removed), multiset confirmation, ADR 0014
(proposed) with the Cloud Run verify prototype, 0.4-01 campaign controller, 0.4-02 adapters,
0.4-04 emergency dry-run, doc 32 reviews (bootstrap, S-02, ADR 0013, FinOps, order).
**Next:** read-only billing reconciliation for G-08 and S-01, one consolidated query **at or after
2026-12-12T22:42Z** (not before); update `cost/ledger.json` (pending if incomplete, never zero
without evidence); confirm project state without restoring. **No GCP provisioning until a
specific new authorization.** Remote branch `v0.3.0-offline`: not deleted; recommendation in doc
31 (marginal benefit, PR head ref keeps the commit).

After v0.3.0 (main `8f7a94e`, tag `v0.3.0`, release published): local branch `v0.4.0-offline`
(not pushed) with 0.4-03 evidence export and the bootstrap authorization package (doc 30).

## Where things are

- Remote `origin` = github.com/matheusjo83/payer-data-readiness-gcp (public, MIT). `main` at
  `8f7a94e`, tags `v0.2.0`, `v0.3.0` + releases. Ruleset `protect-main`: no deletion, no force push, PR
  required, required checks `python`, `terraform`, `checkov` (strict).
- PR #1 merged (squash). Branch `v0.3.0-offline` still on the remote (doc 31 recommendation).
  Working branch `v0.4.0-offline` (pushed, CI on push, no PR).
- v0.3.0 status per item: doc 04 (done 0.3-01, 0.3-03, 0.3-07, 0.3-08…0.3-12; partial 0.3-02,
  0.3-04, 0.3-05; pending 0.3-06).
- Open for the owner: ADR 0013 decision (recommendation: Firestore with controls; doc 24 §10),
  C1 cap 4h30 (candidate; triple-fault path 5.25 > 5.00, doc 06), SD-02 (doc 25), G-08 cost
  reconciliation, the S-01 real-validation plan (doc 19; separate authorization).
- Upstream read-only clone and the benchmark environment: only in a session scratch directory
  (never committed); recreate with `git clone --depth 1 --branch v3.10.0`, check the commit
  against `upstream.lock`. The benchmark uses compose project `pdrbench` only.

## Authorizations

- A-10 (seventh brief): push and further commits on `v0.4.0-offline` (no PR, no main); offline
  development; ADR 0014 (S-03 alternative A) as proposal; offline reversible prototypes; review of
  authorization packages; read-only reconciliation at G-08 ≥ 2026-12-12T20:40Z, S-01 ≥ T22:42Z.
  Blocked: bootstrap, WIF, Cloud SQL, Cloud Run, Compute, Artifact Registry, S-02/S-03
  authenticated, hybrid-lease authenticated validation, C1, campaigns, vulnerable images, new
  provisioning or spend, the v0.4.0 PR.

- A-09 (sixth brief): S-01 authenticated — **used and closed** 2026-12-11 (doc 28 §9). Still in
  force: the read-only billing query for G-08/S-01 reconciliation (≥ 24 h after each deletion; no
  export, no BigQuery, no resources); PR #1 integration and the v0.3.0 tag after the 14-point
  checklist. Everything else blocked (A-09 §18).

- A-08 (fifth brief): G-04/G-08 for the lease spike only — **used and closed** 2026-12-11
  (doc 24 §10). The temporary project can be undeleted for 30 days [D]; nothing else to remove.
  Pending: cost reconciliation (ledger entry `pending`; billing account in BRL) ≥ 24 h after.
  Isolated gcloud config `~/.config/pdr-g08-gcloud` has no credentials; its journal and logs
  stay local (redacted copies in `docs/evidence/v0.3.0/g08/`).

- Granted: A-01…A-06; A-07 (fourth brief): 4h30 as a C1 candidate (5 h stays traceable, 6 h
  default), G-08 plan approved as a basis **without execution**, SD-02 accepted temporarily,
  GitHub activity on this repository (branch, commits, push, PR #1, offline CI, integration after
  the offline acceptance and the 12-point list, then tag/release).
- Not granted: any GCP login or call (G-04…G-15), APIs, billing, projects, Firestore, buckets,
  service accounts, real WIF, authenticated plan, apply, watchdog or cleanup real runs,
  authenticated spikes, campaigns, any spend; "My First Project"; other repositories.

## Tests run (2026-12-11, branch `v0.3.0-offline`)

- `python3 -m unittest discover -s tests` → 272 tests OK (19 modules).
- `PDR_CHECKOV=separate tools/terraform/check.sh --mutations` → OK (8/8 mutations; guardrails with
  every profile in `profiles/guardrails/`); CI run on `f8c4d17`: python, terraform, checkov green.
- `check_repo`, `check_provenance`, `check_terraform`, `check_workflows`, `iam/check_policy` → 0.
- Local (Docker): `tools/spikes/s02_slot_drill.sh` (extended), `tools/spikes/s01_bearer_probe.py`,
  `tools/bench/c1_local.py` (3 runs; doc 06).

## Toolchain

`tools/terraform/install.sh` installs into `.tools/` (gitignored). TFLint plugins in
`.tools/tflint-plugins` when run through `check.sh`.

## Do not touch

The owner's local AWS checkout (`payer-data-readiness-aws`, now on branch `breakglass-offline`,
worked on by another agent) and the original project's checkout.
Also the stopped `payer-*` containers and images on this machine (another local stack of the
upstream): upstream code hard-codes `payer-fhir-gateway`, so local runs go through the docker shim
with an explicit map (`tools/bench/c1_local.py`), never with plain `docker` on PATH.
