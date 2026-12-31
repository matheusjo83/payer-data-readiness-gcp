# 109. EEF: the conditions of a baseline, as an extension

Status: **done**, PR #89 merged as `3cd1e9b` (EEF-EXT), authorized by the owner on 2026-12-30 (doc 05): PR 6 of [doc 104](104-resumption-analysis.md) §3, gap L20.
The contract `pdr.cec/1.0`, the published kit 1.0.0 and the AWS and Azure projects do not change. Offline, with synthetic values. R1 stays blocked.

Labels: [M] measured or read by us; [O] recorded by the original project, read only; [P] pending.

## 1. The problem

Our evidence documents did not record everything that makes two runs comparable. The original project showed why it matters [O]:

- the publisher of the drug directory (NDC) replaces it on working days, and that alone changed ten tables;
- two versions of DuckDB round an exact tie differently, and seven numbers changed on a screen;
- its synthetic population now records the time zone of the generator, UTC.

## 2. What was added

An extension, `pdr.eef.baseline/1.0`, checked by `tools/eef/baseline.py`:

| Group | Records |
|---|---|
| Baseline | contract, provisional or final, control or candidate, scale, cloud or local. The upstream tag and commit are already in the core |
| Package | digest of the package of that cloud |
| Engine | DuckDB, DuckLake, PyArrow, PostgreSQL |
| Generator | **time zone**, version, digest of the program, seeds, population, reference date, digest of the data |
| NDC | **publication date and digest** |
| Rounding | tolerance of the scores, number of rows, and **each case** with cause, decision and approval |
| Phases | **provisioning, processing, publication and shutdown, separate**, and processor time |
| Cost | per run and per million records |

- What is not known is empty, with a status that says why. Never zero, and a phase of zero seconds is refused.
- A rounding case belongs to the run where it was seen. **The seven accepted by the original do not count here.**
- A baseline is final only with a released tag and a contract. Contract 3.4.0 is recorded as provisional.

## 3. When two documents may be compared (`eef.py compare`)

| Question | Must be the same | Refused |
|---|---|---|
| **provider**: the same baseline in two clouds | commit, contract, engine, generator, NDC, scale, tolerance, arm | provisional baseline, local or simulated runs, DuckDB 1.5.6 against 2.0.x |
| **version**: how the product evolved | provider, environment, generator, NDC, scale, tolerance | two providers |

A condition that one side does not know is a reason to refuse. The answer is a list of reasons, or that the conditions allow it. It gives no winner: **no ranking of clouds**.
G-08, S-01 and S-02 stay valid and unchanged. They do not have the extension, so they are history and not a side of a comparison.

## 4. Why outside the kit

The kit 1.0.0 is published and cannot change, and check K9 fails if a file is added to it. The core accepts any extension, so documents with this one pass the conformance suite as they are. Taking it into a kit 1.1.0, for AWS and Azure, is a decision of the owner; the fields do not name any provider.

## 5. Tests and limits

- 16 tests: every field is required, each condition is changed alone and refuses the comparison, and all the existing documents stay valid. 31 of 32 deliberate defects are caught; the other does not change the result.
- **No real run uses it yet.** The evidence of the original has most of the fields, but does not separate the four phases, and we did not find the version of DuckLake there [M]. Our future campaigns must record them during the run: they cannot be recovered later.
- The module checks what is written, not whether it is true.
- Next, not authorized: the driver of S-02B and the benchmark fill the extension; PR 7 brings the final baseline.
