# 108. S-02B, offline review: time, watcher, stop rules, cleanup and money

Status: **preparation done**, PR #87 merged as `a0abf2f` (S02B-PREP, PR 5 of [doc 104](104-resumption-analysis.md) §3). Updated the same day with the owner's decisions on C12, the stopper and the Auth Proxy (S02B-DEC, doc 05).
**G-14 is not authorized, and USD 0.50 is a proposal, not an authorization to spend.** No Google Cloud call, credential, container, build or grant was used. R1 stays blocked.

It corrects the plan of [doc 36](36-s02b-pg-wal-01-offline-preparation.md), [doc 39](39-pre-g14-operational-review.md) and [doc 40](40-g14-authorization-proposal.md) where they differ. Labels: [M] measured or read by us; [D] public documentation; [E] estimate; [H] hypothesis; [P] pending.

## 1. What the review found

| | Finding [M] | Now |
|---|---|---|
| 1 | The plan has 9 minutes for C12, but three rounds of up to 300 s need 28 | §2: two rounds always fit; a third needs a safe margin |
| 2 | There was **no watcher and no cleanup for S-02B**: the scripts of S-02 refuse its project name | §3: both written and tested with a fake `gcloud` |
| 3 | The cleanup of S-02 also says "done" when the project **does not answer** (no network, expired login); its watcher then leaves, with the instance alive | corrected in the S-02B scripts; those of S-02 stay as its record |
| 4 | The watcher depends on the owner's computer | §3: a stop in the cloud, accepted in concept, specified and not deployed |
| 5 | The estimate left out the public address, network output and the watcher | §5 |
| 6 | The pinned Auth Proxy 2.28.2 is behind: 2.28.3 was rebuilt for flaws of the Go libraries, two of them in HTTP code | §6: 2.28.4 downloaded and pinned; not approved for execution |
| 7 | The driver that would provision and run the cases does not exist, and the code refuses live calls | §7, E06: **mandatory before the campaign**, in its own pull request |

## 2. Time (`control.schedule`)

Limits from T0, the start of the watcher, unchanged: ready by +25 min; last case ends by +74; cleanup at +80; automatic cleanup at +90; window +120; last automatic retry +150.

The cases take 10 (C03), 3 (writer confirmed stopped), 5 (C13) and 2 minutes (C12, the SQL part) [E]. The WAL case takes 12 to 20. A round of C12 takes 6 at worst, and 5 more to give access back before the next.

| Instance ready at | WAL case | Rounds of C12 certain to fit |
|---|---|---|
| +12 or before | 12 min or more | 3, with 2 min of margin |
| +13 to +25 | 12 min or more | 2 |

- A step starts only if its worst case ends by +74 (`may_start`). 
- **Decided by the owner on 2026-12-30:** two **complete** rounds are the minimum for a valid C12 (`c12_valid`), and the result states how many there were. With fewer, the case is incomplete, not passed.
- **The third is optional.** It starts only if, when the second ends, there is time to give access back, run a whole round at its worst, and keep 2 min of margin: by minute +61 (`third_round`).

## 3. Stopping without depending on one thing

| Layer | Where | What it does | What it does not cover |
|---|---|---|---|
| Owner | – | cleanup at +80 | absence |
| `tools/s02b/deadline.sh` | the owner's computer | cleanup at +90, repeated until +150; goes on from the same T0 if started again; writes a heartbeat | computer off, asleep or without network |
| **Stopper** (`control.stopper_jobs`) | Google Cloud | two scheduled requests, at +95 and +125, that delete the instance | it deletes only the instance, not the project; never tested [H] |
| Budget alert | e-mail | warns | it stops nothing |

### The stopper: accepted in concept, not deployed

The owner accepted the idea on 2026-12-30. Creating it needs G-14. `control.py` holds the specification, and the tests check it.

| | Specification |
|---|---|
| Jobs | two in Cloud Scheduler, `pdr-s02b-stop-1` at +95 and `pdr-s02b-stop-2` at +125 min, in UTC, one minute late at most. Each asks the Cloud SQL API to delete the instance [D] |
| Attempts | six each, over 18.5 min at most: the first job ends before the second starts, and the second before +150 |
| Identity | `pdr-s02b-stopper`, only for this, in the temporary project, without keys. Nobody is given the right to act as it, except the owner, who creates the jobs |
| Permission | a custom role with one permission, `cloudsql.instances.delete` |
| Scope | a condition on the grant: only the instance `pdr-s02b-pg` of this project. Cloud SQL accepts conditions by name of instance [D] |
| Expiry | the same condition ends at **+150 min**. A job that is forgotten would try again a year later, without any right |
| Check | `check_stopper` compares what is read back with the specification: two jobs, enabled, with the expected time and target; one grant; one permission; no key. **Any difference, or anything not read, and the instance is not created** |
| Removal | by `cleanup.sh`, after the instance is gone: jobs, grant, identity, role; then the project |

- Cloud Scheduler may send a request twice [D]. The second finds no instance and does no harm.
- The jobs are not tried before the campaign: there is no harmless test of a deletion. The first real use would be the emergency itself, so the watcher and the owner stay as the first two layers [H].
- It adds one API, one identity, one role and one grant. After it acts, the project, the budget and the identities still wait for the cleanup.

`cleanup.sh` says "done" only after reading the project as pending deletion. It refuses any other project, a project with a parent, and an instance that it does not know. If the instance is still there, or the list does not answer, it keeps the stopper.

## 4. Stop rules and cases

`control.decide` receives the state and answers *continue*, *stop new activity* or *cleanup*, with every reason. **A missing or invalid value never means "continue".**

- *Cleanup*: credential exposed; resource outside the project; unexpected permission change; a permission refused; no heartbeat for more than 5 min; stopper not confirmed; estimated cost of USD 0.40 or more; a second reprovision; WAL guard at early cleanup; the writer does not stop, or WAL grows without it; +80 reached.
- *Stop new activity*: WAL guard at its stop level or without a level; +74 reached.

| Case | Unchanged design | Still open |
|---|---|---|
| C03 | three ways to create the CDC user; every administrative operation must be refused (doc 36 §2) | which one passes on Cloud SQL [H] |
| C12 | denial counts only while the control identity still gets in; two complete rounds or more (§2) | how long the denial takes [H] |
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
- **Stopper:** at most USD 0.013 (two jobs, billed by day, over two days), already in the worst case. The rounds of C12 do not change the cost, because the window is the same.
- If the computer is lost at the start, the stopper limits the cost to about USD 0.235. Without it, the cost grows until somebody acts.
- An instance forgotten reaches USD 0.50 after about 6 h, and USD 1.94 after a day. The envelope is **not** a technical limit: only the deletion stops the cost.
- Exposure if authorized: USD 3.17 (2.67 already authorized and 0.50), of 50 in total. Exposure is not spending.
- **Reconciliation.** G-08, S-01 and S-02 are still pending, never zero. The waiting time of all three has passed, and `reconcile.py` now also refuses an early reading of S-02. The billing period of December closes on the 31st: the owner's definitive reading is from January on, by the procedure of [doc 33](33-a11-reviews-and-plans.md) §9. `control.missing` keeps G-14 closed until each one is read, or waived by the owner by name.

## 6. Auth Proxy

Read on 2026-12-30, before the download [M]:

- **Available:** 2.28.4, of 2026-12-22, is the newest release.
- **Security:** 2.28.3 rebuilt the program with Go 1.26.12, for flaws that include excessive processor use in `net/http`. The fixes announced for 2.28.4 are in the Alpine image, which we do not use; its program has newer libraries.
- **Compatible, by reading:** between 2.28.2 and 2.28.4 the program's own code changes only where telemetry is sent, an option we do not use. The options we need are the same. Not tried in execution [P].

It was downloaded from the publisher's address. The SHA-256 is **equal** to the one in the release notes, `9fe4c977265867453b033db36e2d59953ef1562951477163dd9bf4cced1b8025`. The new pin is `tools/s02b/proxy_pin.json`. S-02 keeps its own pin, as its record.

The file was read without running it: it was built with Go 1.26.12 and names 82 libraries. The public OSV database lists no known flaw for them, nor for that version of Go; as a control, the same question about an old Go returned 108.

**The right bytes are not a security approval.** The file has no permission to run, `proxy_problems` refuses it while the pin says `approved_for_execution: false`, and only the owner changes that (E10). The release notes and the file come from the same publisher, so the comparison does not protect against a compromised publisher. The build does not say from which commit it was made.

## 7. What is missing before G-14 (`tools/s02b/entry.json`)

| | What | Who |
|---|---|---|
| E01, E02 | the campaign and the envelope | owner |
| E03 | the stopper: accepted in concept; its creation goes with G-14 | owner |
| **E06** | **the driver: mandatory.** Without DuckDB or containers, reviewed and rehearsed offline | automation, with authorization: decisions and rehearsals in [doc 110](110-s02b-driver.md); the live adapter is still missing |
| E07 | names of the permissions, checked before any instance exists | first step of the campaign |
| E08 | prices read again, less than 7 days before | automation |
| E10 | approval to run the Auth Proxy 2.28.4 | owner |
| costs | G-08, S-01 and S-02 read or waived | owner |

Closed: E04 (rounds of C12), E05 (download and pin) and E09 (scripts and rules tested offline).

Limits of this work: a fake `gcloud` shows the order, the refusals and the retries of the scripts. It does not show that Google Cloud accepts the commands, nor how long the deletion takes.
