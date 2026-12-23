# 74. Policy 1.5.1 and anchor sequence 7: run window A for the B2 probe

Status: **run window, opened only by the owner's merge**. Preparation authorized by the owner on 2026-12-23 (doc 05, "Run
window A"), from `main` `53d3937`. Merge and each dispatch need their own authorization. Only public metadata was read:
no image or database was downloaded, and nothing was built, scanned or run. Nothing is scheduled.

## 1. Contents

**Policy 1.5.1** (`4543ea88c7a722a49e2a928209755776c5ff9181dac857d89b2e556c74205658`) is 1.5.0 (`e0dd7595…`) plus the
window only. A test removes the window and gets back the 1.5.0 digest.

- Approvals are enabled.
- Four grants of the pinned scanner (`anchore/grype:v0.122.1@sha256:66158370…`), all from 2026-12-23T14:30:00Z to
  **2026-12-24T06:20:00Z** (03:20 in Brasília): `pull`, `db-update`, `artifact-read` and `tool-execution`. The last one is
  bound to the database snapshot `f5ff6678…`. The two that read or scan have no network.

**Anchor sequence 7** (version 1.6.0) pins 1.5.1 and lists 1.5.0 as superseded. The database locator, verifier 1.10.0 (bundle
`7951e120…`), workflows, recipe, triage and official records are unchanged.

## 2. Confirmations, 2026-12-23 14:29Z to 14:33Z [M]

| Item | Result |
|---|---|
| Snapshot | the pinned archive answers 200 without redirect, 241,386,685 bytes; the public listing still names it, with the same SHA-256 and build time (06:20:21Z) |
| Snapshot age | 24 h end at 2026-12-24T06:20:21Z, 21 s after the grants |
| Official records | the 6 files match the hashes in the triage. A new reading gave the same severities and no exploitation. Valid until 2026-12-30T14:16:37Z |
| Supplier's advisories | the 30 that affect the base are the same as in doc 73 |
| Base identity | index, `linux/amd64` manifest, configuration and layers still served; the 8 signed statements verify again |
| Gates SG0 to SG5 | code and workflows unchanged; in the policy only the version, description, approval switch and grants differ |
| Environments | both require the owner's review, forbid self-review, give administrators no bypass and accept only `main` |
| Other runs | none active, none scheduled |

**Not guaranteed:** that the snapshot stays available until the end. The supplier publishes no retention promise. An earlier
snapshot was still served 37 h after it was built (doc 65), and the next publication is expected only at about 06:20Z [H].
If it disappears, the run refuses (`db_unavailable`); there is no fallback to another one.

## 3. Time plan

| Limit | UTC | Brasília |
|---|---|---|
| Recommended latest first dispatch [E] | 2026-12-23 22:00 | 19:00 |
| Last job approval or start (a job may take 4 h) | 2026-12-24 02:20 | 23:20 |
| End of the grants | 2026-12-24 06:20 | 03:20 |

V1 and V2 (doc 57 §4) need two runs and six jobs, each started by an approval of the owner:

1. Run 1: build; execution approved with a wrong comment, which must be refused (V1.5).
2. Run 1, attempt 2: a re-run of the failed job, requested by a person, approved with the comment of attempt 1; must be
   refused (V2.1 to V2.3).
3. Run 1, attempt 3: approved with the right comment; must execute (V1.1 to V1.4).
4. Run 2: build and execution; the approvals of run 1 must not count (V2.4).

The longest run so far took 8 minutes, before the scan [M]. With the scans and the owner's six approvals, 2 to 3 hours in
all [E]. Starting by 22:00Z, that ends by about 01:00Z, still before the last start. **The scan and the execution have never
run here, so their time is an estimate.**

**Rules.** The re-runs of steps 2 and 3 are part of the test and need the owner's authorization; nothing is retried
automatically. Any unexpected result stops the campaign.

## 4. Closing

- **When:** as soon as V1 and V2 end, or at the first stop. A PR with a new policy (approvals disabled, no grant) and anchor
  sequence 8, to be merged by the owner. The previous closing PR took about 10 minutes to prepare [E].
- **If it is late:** from 06:20Z every run is refused before any pull or build, without any action. Approvals would stay
  enabled until the merge, with nothing they could release.
- Going back to policy 1.5.0 or anchor sequence 6 is refused.

## 5. R1 stays blocked

No dispatch of R1 is authorized. **The policy does not separate candidates:** R1 keeps its earlier build authorization, and the
grants belong to the scanner, not to a candidate. If someone dispatched it, a build would still need the owner's approval, and
SG1 would refuse before any execution: its base has High findings and its specification has no triage. The control during the
window is therefore not to approve any run that is not of `probe-b2`.

## 6. Pending: cryptographic tests in CI

| Where | Tests of the signature tool | Result |
|---|---|---|
| Local | 5 of 5 run, 4 of them cryptographic | pass [M] |
| CI (run 51356337848, `main`) | 1 of 5 runs, without cryptography | pass; **the 4 cryptographic ones are skipped** [M] |

CI does not install the `cryptography` package. **So a green CI does not show that the signature of the base was verified.** That
evidence is local only. Fixing it needs a pinned dependency and a workflow change, in a separate PR with its own authorization. It
does not affect the gates, which do not use this tool.

## 7. Tests

New `tests/test_policy_1_5_1.py` (9): exact digest and grants; window inside every validity; edges to the second; another
snapshot, another tool or no anchor refused. With the committed recipe, the probe passes every authorization inside the
window and stops at the hash of the fake database; outside it, nothing is pulled or built. The 1.5.0 tests run on 1.5.0
rebuilt from the committed file. 23 deliberate defects in the policy, anchor, locator, recipe and R1 specification: all caught [M].

## 8. Next, each with its own authorization

1. Merge of this PR.
2. First dispatch of `probe-b2`, by about 22:00Z.
3. Closing PR.
