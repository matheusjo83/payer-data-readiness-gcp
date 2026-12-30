# 108. S-02B, offline review: time, watcher, stop rules, cleanup and money

Status: **draft PR** (S02B-PREP), authorized by the owner on 2026-12-30 (doc 05): PR 5 of [doc 104](104-resumption-analysis.md) §3.
**G-14 is not authorized, and USD 0.50 is a proposal, not an authorization to spend.** No Google Cloud call, credential, container, build or grant was used. R1 stays blocked.

It corrects the plan of [doc 36](36-s02b-pg-wal-01-offline-preparation.md), [doc 39](39-pre-g14-operational-review.md) and [doc 40](40-g14-authorization-proposal.md) where they differ. Labels: [M] measured or read by us; [D] public documentation; [E] estimate; [H] hypothesis; [P] pending.

## 1. What the review found

| | Finding [M] | Now |
|---|---|---|
| 1 | The plan has 9 minutes for C12, but three rounds of up to 300 s need 28 | §2: two rounds are certain to fit, three only if the instance is ready by minute 14 |
| 2 | There was **no watcher and no cleanup for S-02B**: the scripts of S-02 refuse its project name | §3: both written and tested with a fake `gcloud` |
| 3 | The cleanup of S-02 also says "done" when the project **does not answer** (no network, expired login); its watcher then leaves, with the instance alive | corrected in the S-02B scripts; those of S-02 stay as its record |
| 4 | The watcher depends on the owner's computer | §3: specification of a stop in the cloud, for the owner to decide |
| 5 | The estimate left out the public address, network output and the watcher | §5 |
| 6 | The pinned Auth Proxy 2.28.2 is behind: 2.28.3 was rebuilt for flaws of the Go libraries, two of them in HTTP code | §6: move to 2.28.4 before any use |
| 7 | The driver that would provision and run the cases does not exist, and the code refuses live calls | §7, E06: it needs its own authorization |

## 2. Time (`control.schedule`)

Limits from T0, the start of the watcher, unchanged: ready by +25 min; last case ends by +74; cleanup at +80; automatic cleanup at +90; window +120; last automatic retry +150.

The cases take 10 (C03), 3 (writer confirmed stopped), 5 (C13) and 2 minutes (C12, the SQL part) [E]. The WAL case takes 12 to 20. A round of C12 takes 6 at worst, and 5 more to give access back before the next.

| Instance ready at | WAL case | Rounds of C12 certain to fit |
|---|---|---|
| +14 or before | 12 min or more | 3 |
| +15 to +25 | 12 min or more | 2 |

- A step starts only if its worst case ends by +74 (`may_start`). If the denial comes early, a third round may fit; it is never forced.
- **Proposal:** two rounds are the minimum for a valid C12, and the result states how many there were. The other options are a longer window, which costs more and is not proposed, or a shorter limit per round, which could miss a slow denial.

## 3. Stopping without depending on one thing

| Layer | Where | What it does | What it does not cover |
|---|---|---|---|
| Owner | – | cleanup at +80 | absence |
| `tools/s02b/deadline.sh` | the owner's computer | cleanup at +90, repeated until +150; goes on from the same T0 if started again; writes a heartbeat | computer off, asleep or without network |
| **Stopper** (`control.stopper_jobs`) | Google Cloud | two scheduled requests, at +95 and +125, that delete the instance | it deletes only the instance, not the project; never tested [H] |
| Budget alert | e-mail | warns | it stops nothing |

The stopper uses Cloud Scheduler, which can call the Cloud SQL API directly with the token of a service account [D]. Its identity could do one thing: `cloudsql.instances.delete`, in the temporary project. No code, key or container is needed. It adds one API, one identity, one custom role and at most USD 0.013 [E].
It would have to be read as enabled **before** the instance is created, and it is the last thing removed before the project. Doc 39 §12.6 did not propose anything outside the computer; this is a new proposal, and **the owner decides** (E03). The alternative is to accept the dependence, with the computer kept awake and a second device at hand.

`cleanup.sh` says "done" only after reading the project as pending deletion. It refuses any other project, a project with a parent, and an instance that it does not know. If the instance is still there, or the list does not answer, it keeps the stopper.

## 4. Stop rules and cases

`control.decide` receives the state and answers *continue*, *stop new activity* or *cleanup*, with every reason. **A missing or invalid value never means "continue".**

- *Cleanup*: credential exposed; resource outside the project; unexpected permission change; a permission refused; no heartbeat for more than 5 min; stopper not confirmed; estimated cost of USD 0.40 or more; a second reprovision; WAL guard at early cleanup; the writer does not stop, or WAL grows without it; +80 reached.
- *Stop new activity*: WAL guard at its stop level or without a level; +74 reached.
- If the owner accepts the dependence on the computer instead of the stopper, the rule about the stopper must change with that decision.

| Case | Unchanged design | Still open |
|---|---|---|
| C03 | three ways to create the CDC user; every administrative operation must be refused (doc 36 §2) | which one passes on Cloud SQL [H] |
| C12 | denial counts only while the control identity still gets in | the number of rounds (§2) |
| C13 | an inactive slot is dropped by name and read again | – |
| WAL | guard that observes and recommends (PG-WAL-01), stop at 65 % of the disk | speed with the upstream's own changes [P] |

The upstream's generators of data use only `psycopg`. Its CDC reader loads DuckDB, which the gate does not approve on this computer, so **the campaign must not run it**: slots are read with SQL. The container for local tests and the DuckDB suite in doc 36 are no longer entry conditions.

## 5. Money

Public pages read again on 2026-12-30 without a login ([record](../cost/s02b-price-check-2026-12-30.json)): **no price of the estimate changed** [M].

| Worst case, 210 instance minutes [E] | USD |
|---|---|
| before | 0.245 |
| with public address, 0.05 GiB of output and the stopper | **0.302** |
| with 30 % on top | **0.393** |
| envelope proposed | 0.50 |

- The proposal still holds. The public address is listed only "while idle"; it is counted for the whole time.
- An instance forgotten reaches USD 0.50 after about 6 h, and USD 1.94 after a day. The envelope is **not** a technical limit: only the deletion stops the cost.
- Exposure if authorized: USD 3.17 (2.67 already authorized and 0.50), of 50 in total. Exposure is not spending.
- **Reconciliation.** G-08, S-01 and S-02 are still pending, never zero. The waiting time of all three has passed, and `reconcile.py` now also refuses an early reading of S-02. The billing period of December closes on the 31st: the owner's definitive reading is from January on, by the procedure of [doc 33](33-a11-reviews-and-plans.md) §9. `control.missing` keeps G-14 closed until each one is read, or waived by the owner by name.

## 6. Auth Proxy

Version 2.28.3 (2026-12-15) was rebuilt with Go 1.26.12 for flaws that include excessive processor use in `net/http`; 2.28.4 (2026-12-22) is the newest [D, release notes]. We did not study whether they can be reached in our use. The published digest of 2.28.4 for Linux is `9fe4c977265867453b033db36e2d59953ef1562951477163dd9bf4cced1b8025`. It was **not downloaded**; the pin changes only after the owner authorizes the download (E05).

## 7. What is missing before G-14 (`tools/s02b/entry.json`)

| | What | Who |
|---|---|---|
| E01, E02 | the campaign and the envelope | owner |
| E03 | stopper in the cloud, or the dependence on the computer | owner |
| E04 | two rounds as the minimum of C12 | owner |
| E05 | download of the Auth Proxy 2.28.4 | owner, then automation |
| E06 | the driver, without DuckDB or containers | automation, with authorization |
| E07 | names of the permissions, checked before any instance exists | first step of the campaign |
| E08 | prices read again, less than 7 days before | automation |
| costs | G-08, S-01 and S-02 read or waived | owner |

Limits of this work: a fake `gcloud` shows the order, the refusals and the retries of the scripts. It does not show that Google Cloud accepts the commands, nor how long the deletion takes.
