# 107. A lost reply to a COMMIT: rules, local bench and what is still a hypothesis

Status: **done** as rules and model, PR #86 merged as `8bcaacb` (BENCH-1), authorized by the owner on 2026-12-30 (doc 05): PR 4 of [doc 104](104-resumption-analysis.md) §3, gap L06.
Nothing here changes the gate, an image, a permission or a workflow. R1 stays blocked. **L06 stays open:** what is shown is the rules, on a local model.

Labels: [M] measured or read by us; [O] measured by the original project, read only; [D] public documentation; [H] hypothesis; [P] pending.

## 1. The problem

The writer sends COMMIT to the catalog, and the connection drops. Did it commit? The original project cut the connection on purpose, with DuckDB 1.5.6 and 2.0.1, a real DuckLake, PostgreSQL and **local files** [O]:

| Cut | The writer is told | A new connection finds |
|---|---|---|
| before the COMMIT arrives | the commit failed | nothing: true |
| after it was done | **the same error** | a snapshot that names files that are gone: **DuckLake deleted them**. The table cannot be read, and writing again does not repair it |

Source: `docs/phase-13-plan.md` and `spikes/engine/lost_commit.py`, provisional commit `f930b4f`. Read, not run here and not changed.

## 2. The rules (`lifecycle/pdr_lifecycle/commit_recovery.py`)

| Situation | Decision |
|---|---|
| Any error, of any kind | ask the catalog, through a new connection, for the key of the write |
| Key there, files there | done; never written again |
| Key there, files gone | **damaged**: stop. A named person approves going back to the state before, and the write is done again |
| Key absent, no session can still commit, history complete | proven absence: write again with the same key, 3 times at most |
| Anything else: no answer, a session still open, trimmed history, key twice, table damaged by another write | **stop**: `needs_reconciliation` |
| Somebody else wrote after the damage | no automatic way back: it would lose that work |

**Files:** one is deleted only if no kept snapshot names it, nothing is unsettled, no session is open, it is old enough, and the catalog answered just before that deletion.

**Two points go beyond the original's experiment:**
- An absent key is not proof while a session is still open. In the bench, a COMMIT arrives after the client gave up; trying again at once would have doubled the rows.
- Going back is refused if another write came after.

**Preconditions, not given by this module:** a single writer (the lease), one execution per intent (the claim), and no expiry of snapshots while a write is unsettled.

## 3. The bench (`tools/bench/commit_faults.py`)

| Real | Model |
|---|---|
| SQLite transactions in a server process; TCP cut at the COMMIT; processes killed with SIGKILL; files on disk | the writer: it does what §1 says DuckLake does. **No DuckDB, DuckLake or PostgreSQL runs here:** the gate approves no DuckDB extension on the host, and containers were not authorized |

Results [M, local model], reproduced by a test on every run ([local.json](evidence/commit-faults/local.json)):

| Case | Result |
|---|---|
| Lost before, once or twice | written again, exact rows |
| Lost before, 3 times | `not_committed` after 3 attempts, nothing left behind |
| Lost after | damage seen, no write on top; after recovery, exact rows |
| **Control: trying again without asking**, lost after | **table unreadable**; if the files survive, **rows twice, with no error** |
| Writer without the right to delete files | nothing damaged: the look finds the write done |
| Deleted files can be brought back | recovered without writing again |
| 36 writes under 62 random cuts (3 seeds) | rows exact after each one; 20 recoveries; no file of a confirmed write deleted by the clean-up |

| Test of doc 104 §8 | State |
|---|---|
| T01 integrity, T02 lost reply, T03 unknown stops, T04 recovery, T05 one run per intent, T06 interruption, T07 concurrent writers, T09 orphans, T11 bounded retries, T12 catalog against objects, T14 rows reconciled | shown **on the model** |
| T15 memory and duration | [P]: a model says nothing about them |
| T08, T10, T13, T16, T17, T18 | campaign only, as before |

## 4. Findings in this repository

1. **`run_statement` calls a second lost reply a failure** [M]. After an ambiguous error it asks, tries again, and if the reply of that attempt is also lost it returns `failed`, not `needs_reconciliation`, and calls the clean-up hook. The write may have committed.
   The file is part of the pipeline image, so a correction needs an authorized build. It is **not changed here**: a test records the defect, and another shows that `settle` around it, with its own retry off, decides correctly. To correct in PR 8.
2. **The cloud design has no protection for these files** [M, reading of Terraform and IAM]. The role of the jobs can delete objects, and the lakehouse bucket keeps neither versions nor deleted objects. If DuckLake does on Cloud Storage what it does on local disk, the loss is final [H].

## 5. Local evidence and hypotheses about Google Cloud

| Statement | Status |
|---|---|
| The rules decide correctly in the cases of §3 | [M] on the model |
| DuckLake gives the same error and deletes the files, on local disk | [O] |
| It does the same on Cloud Storage | [H]. S-01 saw that its bulk deletion **fails** there (doc 28), so it might not |
| A writer without `storage.objects.delete` avoids the damage, and DuckLake accepts the refusal | [H]. Creating a new object does not need that right [D]; compaction and expiry would |
| Versions or soft delete bring the files back with the same content | [H] for this use; both have a storage cost |
| `quiet()` can be answered in PostgreSQL by the sessions of the writer's user | [H]; the behaviour of Cloud SQL in a restart is T18 |
| The key fits in the snapshot message (`set_commit_message`) and can be read back | [O] on local files |

**No operational equivalence is claimed.** A simulation can show that a rule is wrong; it cannot show that the cloud behaves as the model.

## 6. Acceptance

| Criterion of this PR | Result |
|---|---|
| Both cuts give the writer the same error, and are told apart afterwards | met |
| No write without a proven absence; never more than the limit | met |
| Exact rows after every settled or recovered write | met, 36 of 36 random writes and all named cases |
| No file named by a snapshot deleted by the clean-up | met |
| Every unknown state stops | met |
| The control without the rules fails | met: unreadable table, and doubled rows |
| Deliberate defects are caught | 28 of 28; two harmless changes passed |

**L06 closes only when** an adapter for DuckLake passes the same cases with the real engine and PostgreSQL, locally, and then with Cloud Storage and Cloud SQL in S-01B, each with its own authorization.

**Correction, 2026-12-30.** `Files.test_01` failed once by chance in the CI of `main`. SQLite locks the file for a moment while it closes a finished connection, and the model read that as an open session: 1,102 of 23,043 tries in a loop made for this. It now waits up to 1 s: none of 21,393. The rules did not change, and the mistake was on the safe side: a file was kept.

## 7. Not done, and next

- **Adapter for DuckLake** and its local run: needs an authorization for the engine (host load in the gate's policy, or a container).
- `gs://` paths, also listed for PR 4 in doc 104: not in this brief.
- **Protection of the files.** The owner chose the direction on 2026-12-30: both the least right to delete and recoverable objects, conditional on compatibility and costs before S-01B ([ADR 0021](adr/0021-protection-of-lakehouse-objects.md)). No permission changes here.
- Upstream loads replace whole tables, except the changes of the CDC, whose position is committed with them [O]. For those, a new snapshot of the source is the original's advice.
- The four P0 of the gate (GATE-P0-LIB, -VER, -COV, -PY) stay open and were not started.
