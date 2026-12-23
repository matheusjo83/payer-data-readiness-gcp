# 85. Decisions D8 to D10, and the GCP work that does not depend on the next baseline

Status: **draft PR, documentation only**. Authorized by the owner on 2026-12-23 (doc 05, "D8 to D10"), from `main` `96dd66d`.
Policy 1.5.4, anchor sequence 11, verifier 1.11.0, the recipe, the workflows and the absence of grants are unchanged. **R1 stays blocked.** The sequence below is a
**recommendation**: each step needs its own authorization.

**Update 2026-12-23:** merged as `882d61c` (PR #66). Step 1 implemented offline in [doc 86](86-sg1-refusal-list-and-tmpfs.md) (PR #67, `b5979c4`).
The SG3 correction of [doc 87](87-sg3-user-and-volumes.md) comes between steps 1 and 2 and uses anchor 13 (PR #68, `670cfca`).
[Doc 90](90-container-output-swap-and-layers.md) uses anchor 14, so steps 2 and 4 become 15 and 16. Step 3 also checks [doc 89](89-probe-isolation-criteria.md), with the probe of [doc 91](91-probe-version-2.md), which uses no anchor.

Labels: [M] read or measured; [E] estimate; [H] hypothesis.

## 1. Decisions recorded

| # | Decision of the owner | What it does not authorize |
|---|---|---|
| **D8** | DuckDB 2.0 is the **strategic direction**, as candidate for the next shared baseline. Baseline v3.10.0 is kept | any change in the original project, in the pin or in the recipe |
| **D9** | [ADR 0020](adr/0020-evidence-for-version-matches.md) **accepted in concept, without operational effect**. Exploited vulnerabilities stay blocked in cases 1 and 2. For Critical and exploited ones, case 3 also needs a technical comparison by a person with the original library's official correction. The proof must link the corrected code to the artifact really built | implementation. **Rule A stays in force** until implementation, adversarial tests, independent review and a specific authorization |
| **D10** | the owner takes the alert personally to the sessions of the original and AWS projects | any change, issue or pull request in those repositories |

PR #65 was merged by the owner as `96dd66d`; the tree is identical to the reviewed head `f1531c7`. `main` CI run 51411982764 is green: 1,737 tests, 4 of 4 cryptographic tests [M].

## 2. What depends on the next baseline

The test applied: **if the shared baseline moves to DuckDB 2.0, must this work be done again?**

| Work | Again? | Why |
|---|---|---|
| SG1 diagnostic (doc 82 §7); temporary area (doc 81 §5) | no | they concern the gate, not a component. The 64 MB size may need review for another self-check [H] |
| Operational validation of GATE-PIN, and V2.5 | no | the probe contains no DuckDB. Later anchors are checked again in each run, at no extra cost |
| Reconciliation of costs already incurred | no | past facts |
| S-02B and PG-WAL-01 (Cloud SQL) | no, for the cloud part | they concern PostgreSQL, permissions and the log. One local entry check uses DuckDB 1.5.6 and may be repeated |
| Definitive shutdown procedure, offline part (0.8-08) | no | platform procedure |
| Build record, inventory rule and rule B | **design: no. Code: partly** | the format is general; the list of libraries and the way to collect it depend on the DuckDB version |
| R1 recipe and triage, Debian packages, new bases, authorization of the Dockerfile | **yes** | tied to versions, hashes and the list of findings of one DuckDB |
| Equivalence, local benchmark (0.5-03), image publication (G-12), S-03, C1 | **yes** | they use the pipeline image or HAPI, or compare with the baseline |
| HAPI 9 build | **probably** [H] | it should enter the same shared baseline, with one regression |
| Synthea generator | **yes**, in part | its image is built on top of the pipeline image [M] |

## 3. Change from doc 81: a smaller gate PR

Doc 81 §10 put all gate changes into one PR, to change the anchor once. That assumed the recipe would follow at once. With D6 and D8 it does not, so **the PR is split**:

| | Gate PR now | Later, with the new baseline |
|---|---|---|
| Content | SG1 diagnostic; temporary area | build record, inventory rule, rule B, Debian packages, new bases, authorization of the Dockerfile |
| Can it be tested in operation now? | the temporary area, with the probe. The diagnostic appears only on a refusal, so its evidence stays offline until one happens | no candidate exists to use it |

- **The inventory rule is left out on purpose.** Rule B needs the same build record. Writing the rule now would mean changing its format, code and tests when rule B is written.
- **Cost of the split:** one more anchor change, for the postponed items. They can share the PR that authorizes the future recipe.
- **Cost of running the probe now:** doc 81 used one window for the probe and for the diagnostic build of R1. Alone, the probe needs its own window: **two more PRs** (steps 2 and 4).
  The alternative is to wait for the new recipe, without a date. **Recommendation: run it now.** GATE-PIN has never run on GitHub in a campaign, and a defect found
  with the small probe is cheaper than one found with DuckDB. If the owner prefers fewer PRs, step 1 is still useful alone.

## 4. Recommended sequence

| Step | What | Who | Depends on | Changes the anchor | GCP |
|---|---|---|---|---|---|
| **1** | **Generic gate PR:** SG1 diagnostic and temporary area, with the adversarial tests of docs 81 §5 and 82 §7; new verifier version | agent; owner reviews and merges | authorization to implement | yes, 12 | no |
| **2** | **Window PR:** new database snapshot, grants for at most 24 h, approvals enabled, plan of doc 81 §9 | agent; owner merges | 1 merged | yes, 13 | no |
| **3** | **Probe run:** GP.1 to GP.4 and V2.5; four approvals | owner dispatches and approves | 2 merged, valid window | no | no |
| **4** | **Closing PR:** grants removed, approvals disabled, evidence | agent; owner merges | end of 3, whatever the result | yes, 14 | no |
| **A** | **Cost reconciliation** of G-08, S-01 and S-02: the owner reads Cloud Billing Reports in the console, and a documentation PR records it | owner reads; agent records | nothing: the waiting period ended on 2026-12-15T23:13Z | no | console reading only, by the owner |
| **B** | **Decisions of G-14** (doc 40 §20): identities, stop rule, watcher, envelope of USD 0.50 | owner | A, or an explicit waiver | no | no |
| **C** | **S-02B campaign**, with PG-WAL-01 in observe mode only | under G-14 | B; specific authorization | no | **yes**; worst case USD 0.24 [E] |
| **D** | Design on paper of the build record for ADR 0020 | agent | nothing; better after 1 | no | no |
| **E** | Dry run of the shutdown procedure (0.8-08), offline | agent | nothing | no | no |

Steps 1 to 4 are in series. A, B, D and E can run beside them, under these rules:

1. **Nothing else is merged into `main` between the merge of step 2 and the end of step 3.** The run is bound to one commit (doc 77 §3). PRs of A, D and E are merged before step 2 or after step 4.
2. **C does not run at the same time as step 3.** Both need the owner present, with stop conditions.
3. Any unexpected result stops the step. No automatic retry, and no rerun of old runs.

**Dates to observe**

| Date (UTC) | Effect |
|---|---|
| 2026-12-30 14:16 | the probe's official records expire. If step 3 comes later, step 2 must collect them again: more work in the same PR, not one more PR |
| at most 24 h after the snapshot | end of each window. Step 2 is best prepared on the day the owner can approve the run |
| 2027-01-13 | planned DuckDB 2.0.2: review of the direction D8 |
| 2027-02-01 | second review, one month before DuckDB 1.5 loses support |

## 5. Effort and progress

| | Estimate [E] |
|---|---|
| Pull requests: steps 1, 2 and 4, plus one for A | 4 |
| Runs and approvals on GitHub, for step 3 | 1 run, 3 attempts, 4 approvals |
| Cost in GCP: steps 1 to 4, A, B, D and E | USD 0.00 |

Global progress stays at **42%**: recording decisions completes no item (doc 82 §8). If step 3 passes in full, stage E goes from 8 to 13 of 20 items and the total to about **44%** [E].
If V2.5 is not demonstrated, it is recorded as not passed, as V2.3 was.

## 6. What stays blocked

- **R1**, its recipe and its triage. Also equivalence, image publication, S-03 and C1, for the reasons of §2.
- **Rule B**, until the four conditions of ADR 0020 are met.
- Every GCP operation, until its own gate.
