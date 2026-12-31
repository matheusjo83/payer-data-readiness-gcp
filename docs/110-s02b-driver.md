# 110. S-02B: the driver, rehearsed offline

Status: **done**, PR #91 merged as `b500ad3` (S02B-DRIVER), authorized by the owner on 2026-12-31. It follows [doc 108](108-s02b-offline-review.md) and the order of [doc 39](39-pre-g14-operational-review.md) §8.
**G-14 and the envelope of USD 0.50 are not authorized. Four P0 of the gate are open. R1 is blocked.** Nothing here ran against GCP.

Labels: [M] measured in the rehearsal, on simulated dependencies; [D] documented or designed; [H] hypothesis; [P] pending.

## 1. What exists now, and what does not

| Piece | State |
|---|---|
| `tools/s02b/driver.py` | the order of the campaign and every decision: setup, C03, WAL, stop of the writer, C13, C12, cleanup, result |
| `tools/s02b/driver_sim.py` | invented cloud, database, workstation, watcher and stopper jobs, moved by one clock; 51 scenarios |
| **Live adapter** (the real calls to the APIs, the database and the proxy) | **does not exist.** The driver refuses anything that is not simulated. It needs its own review, and G-14 |

E06 of the entry list therefore stays **open**: its first half is done. The evidence collectors M01 to M14 are joined to the driver with the live adapter.

## 2. The rules, applied by code

- **Time** counts from the T0 of the watcher. A step starts only if its worst case ends by +74.
- **Before the instance:** clock compared with the cloud, deadlines checked together, budget, stopper read back, permissions read. One problem, no instance.
- **A write without a clear answer** is never repeated blindly. Its effect is read for up to a minute. Done: go on. Not done: once more. Not known: cleanup.
- **A lost reading** never means "fine": 90 s without a WAL sample stops new cases, and 5 min without the security state ends the campaign.
- **C03:** a denial counts only with its reason. An answer lost on the way makes the variant "not measured", not "failed".
- **C13 before C12:** access is taken away only after the slots were read and none is left.
- **Cleanup always runs**, also after a defect in the driver. Only the mark of `cleanup.sh` counts as done. Three tries, then the driver waits for the watcher until +150 and says that the owner must act.
- **Started again after a crash:** cleanup only. The cases do not go on.

## 3. The deadlines together

Calculated from the job specifications themselves (`driver.coordination`), over midnight, the end of the year and 29 February:

| Minute | Who | What |
|---|---|---|
| +74 | driver | last minute of any case |
| +80 | driver | cleanup at the latest |
| +90 | watcher | cleanup without the driver, then every 5 min |
| +95 to +114.5 | job 1 | deletes the instance; last attempt ends before job 2 starts |
| +125 to +144.5 | job 2 | the same |
| +150 | – | the right of the jobs expires; the watcher gives up and warns |

**New: the clocks.** The watcher uses the clock of the workstation, the jobs that of the cloud. A difference of 5 min would let job 1 run before the watcher, or the right expire during the last attempt. More than **60 s**, or no reading: no instance is created.

## 4. C12: two corrections found by the rehearsal

1. **A clean round could be lost by chance.** The rule accepted "still connected after 300 s" only if the last probe was within 5 s of the limit. Probes also take time, so the last one could fall earlier, and the round became "inconclusive". The rule now counts the time of the probes, and refuses a round with a hole in it (workstation asleep).
2. **The planned 6 min held only with a limit per probe.** At 5 s per probe the worst round takes 365 s. At **4 s** it takes 355 s. The live adapter must apply that limit [P].

The record now also says between which two probes the denial happened. The third round starts only with 2 min of margin, and a round with a failure does not count.

## 5. The rehearsal

| Asked | Simulated result [M] |
|---|---|
| Communication lost | up to about 1 min: the campaign goes on. Longer: no new case. For good: the driver cannot clean, and job 1 deletes the instance at +95 |
| Workstation lost | at every minute from 0 to 77: instance deleted at +95; if job 1 fails, at +125 |
| Driver ended, watcher alive | cleanup at +90 |
| Ambiguous answer | each of the 8 writes, in three forms: never two instances; the round whose moment is not known does not count |
| Permission missing | before the instance: not created. Later: cleanup. In the cleanup itself: never "done"; the jobs delete the instance and the owner is called |
| Deadline passed | setup, creation, C03 and cases: no new step, cleanup |
| Cleanup not complete | three tries, then the watcher; a cleanup that ends after +120 is not a complete run; `cleanup.sh` itself was run with a stand-in for `gcloud` |

**What the rehearsal does not cover:** workstation lost **and** both jobs failing. The instance then stays alive until the owner acts (about USD 1.94 a day [E], doc 108 §5). The budget only warns.

Tests: 18, with about 750 runs of the driver; 52 of 54 deliberate defects caught, the other two covered by a second barrier; the harmless controls passed. They also found that an unreadable journal prevented the cleanup; corrected.

## 6. Simulated is not operational

- The mode is written by the driver, never received. Every event, the report and the evidence document say `simulated`; the report has `operational_evidence: false`.
- These results show **what the driver decides**. They do not show how Cloud SQL, IAM or Cloud Scheduler behave: how long a revocation takes, whether a job starts on time, or what a real refusal looks like [H].

## 7. Before the campaign

Live adapter with its own review; E01, E02, E03, E07, E08, E10; the cost of G-08, S-01 and S-02 (doc 108 §7).
