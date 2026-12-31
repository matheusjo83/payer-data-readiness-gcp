# 111. Pause of the GCP work: state, progress and how to resume

Status: **closing record, documentation only**, asked for by the owner on 2026-12-31. No release or tag. The work stops here until a new brief.
**G-14 and the envelope of USD 0.50 are not authorized. Four P0 of the gate are open. R1 is blocked.**

Labels: [M] measured or read; [E] estimate; [H] hypothesis; [P] pending.

## 1. State at the pause (2026-12-31, about 01:00Z)

| Check | Result [M] |
|---|---|
| `main` | `b500ad3` (PR #91), CI 52874480998 green, 2,230 tests. Its tree is the one reviewed in the pull request |
| Pull requests and runs | none open and none running before this record |
| Gate | policy 1.5.11, verifier 1.17.0, anchor 24; **approvals off**, no tool grant, no approval to load on the host |
| Campaigns | none started since S-02 (2026-12-12). On this workstation: no watcher, proxy or container running |
| Cloud | **not read in this session**: no credential was used. The last records show the three temporary projects as deleted |
| Local files | nothing uncommitted, no stash. **Four local branches have commits that exist only on this disk** (below) |

Local branches never published: `a24a-full-preserved` and `runtime-supply-chain-offline` (same two commits, `f9e37fa` and `c307195`; kept local by the owner's decision, doc 05),
`docs/a19-1-close` (`7e43caf`) and `docs/a20-1-close` (`06a42b2`). They are safe in git, but a failure of the disk would lose them.

## 2. Delivered in this resumption (PRs #83 to #91)

| PR | Delivery | Doc |
|---|---|---|
| #83 | analysis: six P0 gaps, critical path | [104](104-resumption-analysis.md) |
| #84 | gate: inventory compared with the bytes, proof of scanner coverage | [105](105-inventory-and-coverage.md) |
| #85, #90 | CI in about one minute instead of three; a missing Terraform test fails it | [106](106-ci-duration.md) |
| #86 | lost reply to a COMMIT: rules and a bench on a model | [107](107-lost-commit-reply.md) |
| #87, #88 | S-02B: time, watcher, cleanup, stopper, prices | [108](108-s02b-offline-review.md) |
| #89 | EEF: conditions of a baseline as an extension | [109](109-eef-baseline-extension.md) |
| #91 | driver of S-02B, rehearsed offline | [110](110-s02b-driver.md) |

## 3. Progress, counted again

Same weights and rules as [doc 82](82-r1-static-inventory.md) §8. Offline evidence never counts for an item that needs operation. New here: the same points, grouped by nature.

| Group | Stages | Weight | Points | % |
|---|---|---:|---:|---:|
| **Offline development** | A, B, C, and items 0.4-01 to 0.4-04 of D | 31.7 | 30.4 | **96** |
| **Validation without a cloud campaign** | E gate (13 of 20), F images (2 of 15), G equivalence (8 of 28), H GitHub (1 of 3) | 40.0 | 13.0 | **33** |
| **Operation in the cloud** | items 0.4-05 and 0.4-06 of D, I (0.5 of 9), J (0 of 8), K (0 of 1) | 28.3 | 1.4 | **5** |
| **Total** | | 100 | **44.8** | **about 45** |

- **The total did not change with these nine pull requests.** They remove obstacles, but complete no item of the metric: S-02B did not run, and no image was accepted.
- 96% offline does not mean almost finished: work found later (§4) is not in the metric.
- With v3.11.0 the equivalence (2.9 points) has to be repeated, and part of the image points (2.0) may be too [E].
- The 13 items of the gate were earned with earlier verifiers, not with 1.17.0 (doc 97 §7).

## 4. Open items

| Item | State | Blocks |
|---|---|---|
| **GATE-P0-LIB** | a library inside a listed file is found only by a table of short texts | any DuckDB candidate |
| **GATE-P0-VER** | no accepted proof of the version of a copy that shows none (Brotli) | the same |
| **GATE-P0-COV** | products without a recorded answer of the scanner | the same |
| **GATE-P0-PY** | machine code of the official Python image unknown to the gate | pipeline image |
| **L06** | lost reply to a COMMIT: rules tested on a model only. Missing: real DuckLake, `gs://` adapter, `run_statement` (doc 107) | S-01B, C1 |
| **E06, live adapter of S-02B** | decisions rehearsed; the real calls and the collectors M01 to M14 do not exist | S-02B |
| E01, E02, E03, E10 | G-14, envelope, stopper, approval to run the Auth Proxy 2.28.4 | S-02B; owner |
| E07, E08 | names of the permissions; prices less than 7 days old | S-02B |
| Costs of G-08, S-01, S-02 | pending, never zero; read or waive after the billing of December closes | S-02B; owner |
| C03, C12, C13 | failed, partly measured, not verified, in S-02 | S-02B |
| L03, L04, L05 | image, networked PyArrow and DuckDB | v3.11.0 and the P0 of the gate |

## 5. Risks

1. **Jobs of the stopper (residual):** if the workstation is lost **and** both jobs fail, the instance stays alive until the owner acts, about USD 1.94 a day [E]. The budget only warns. That the jobs start on time, and that their right works as written, is [H] until the cloud shows it. To accept or reduce before G-14.
2. **The anchor expires on 2027-01-31.** After that the gate refuses everything until a new anchor is approved. This is safe, and it is work to expect.
3. **Simulated is not operational:** the driver, the stopper and the COMMIT rules were never seen against the real services.
4. **v3.11.0 may change** versions or contract, and then doc 104 §5 and §6 are read again.
5. **Temporary projects** (deleted on 11 and 12 December) are purged after about 30 days [D]. Read the costs early.
6. Local-only branches (§1). Old gcloud configuration folders of G-08, S-01 and S-02 are still on this workstation; they were not opened. Whether a login is still valid is [P], for the owner.

## 6. Phase 13 of the original (read only, 2026-12-31)

- v3.10.0 is still the latest release. **v3.11.0 is not published.**
- Its candidate is still `f930b4f`, the commit already read in doc 104. PR #54 is ready for review, on top of PR #53, which is a draft.
- Its approval is for a closed local context on x86-64. **It does not pass to CI or cloud**, so L04 and L05 stay.

## 7. Recommended order

| Step | What | Needs |
|---|---|---|
| 0 | Check `main`, the anchor and Phase 13 again | new brief |
| 1 | Read or waive the three costs | owner, from January |
| 2 | The four P0 of the gate, LIB and VER first | **not v3.11.0** |
| 3 | Live adapter, then G-14 and **S-02B** | step 1 and the owner's decisions; **not v3.11.0** |
| 4 | Pin of v3.11.0, ADR replacing 0018 | its release |
| 5 | Networked DuckDB and PyArrow, pipeline image, rest of L06 | steps 2 and 4 |
| 6 | Build window; equivalence and benchmark again | step 5 |
| 7 | S-01B, then C1, then 10x and 30x | step 6, each with its own authorization |

- **If v3.11.0 is not out at the resumption:** steps 1 to 3 only.
- **If it is out:** step 2 still comes first, because every image depends on it. Step 3 can go in parallel, in its own pull request.
- **Recommendation:** start with step 2, and choose S-02B as the first campaign: it uses neither DuckDB nor PyArrow.

## 8. What is left, in effort and money

**Assisted time (agent), without the owner's time, waits, windows, bootstrap (D3), C1 and larger scales:**

| Part | Estimate |
|---|---|
| Activities already estimated on 2026-12-30 and not done (B1 to B4, C1 to C4, D1, E2, F1, F2) | 4 h 35 min to 7 h 25 min [E] |
| Four P0 of the gate | 1 h 20 min to 2 h 40 min [H] |
| Live adapter of S-02B | 30 min to 1 h [H] |
| Rest of L06 | 30 to 50 min [H] |
| **Total** | **about 7 to 12 h** |

The three lines marked [H] have no earlier estimate; they compare with PR #84 (25 min) and with the driver. The step that sets the date is not this time: it is the release of v3.11.0, the owner's reviews and the windows.

**Cloud, gross list prices:**

| Campaign | Estimate, USD | Envelope to ask for |
|---|---|---|
| S-02B | 0.30; 0.39 with contingency [E] | 0.50 |
| S-01B | 0.25 to 0.35 [H] | 0.50 |
| C1 at 1x | 2.44; up to 4.95 [E] | 5.00 |
| **Sum to C1** | **3.0 to 5.7** | **6.00** |
| Control plane | up to 1.62 a month [E] | line of the budget |
| 10x and 30x; failure campaigns | [P] | lines of 15.00 and 10.00 |

Earlier authorizations add up to 2.67 of **exposure**, not spending. Cloud operations in this resumption: none.
