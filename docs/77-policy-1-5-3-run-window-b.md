# 77. Policy 1.5.3 and anchor sequence 9: run window B for the B2 probe

Status: **run window, opened only by the owner's merge**. Preparation authorized by the owner on 2026-12-23 (doc 05, "Run
window B"), from `main` `4a44788`. Merge and each dispatch need their own authorization. Only public metadata was read:
no image or database was downloaded, and nothing was built, scanned or run. Nothing is scheduled.

## 1. Contents

**Policy 1.5.3** (`bb566e9fe57b5f5a82f10f0f4265b2e69fc88dba910decde63e2bfd6a8f9a8ad`) is 1.5.2 (`27fde811…`) plus the
window only. A test removes the window and gets back the 1.5.2 digest.

- Approvals are enabled.
- Four grants of the pinned scanner (`anchore/grype:v0.122.1@sha256:66158370…`), all from 2026-12-23T15:05:00Z to
  **2026-12-24T06:20:00Z** (03:20 in Brasília): `pull`, `db-update`, `artifact-read` and `tool-execution`. The last one is
  bound to the database snapshot `f5ff6678…`. The two that read or scan have no network.

**Anchor sequence 9** (version 1.8.0) pins 1.5.3 and lists 1.5.2 as superseded. The verifier (1.10.0, bundle `7951e120…`), gates,
workflows, recipe, triage, official records and database locator are unchanged.

## 2. Confirmations, 2026-12-23 15:03Z [M]

| Item | Result |
|---|---|
| Integration of PR #58 | merged by the owner as `4a44788`; tree equal to the reviewed head `12ae6e1`; `main` CI 51363201615 green |
| Snapshot | **the most recent one published is still the one of window A**, built today at 06:20:21Z, so the locator does not change. The archive answers 200 without redirect, 241,386,685 bytes |
| Snapshot age | 24 h end at 2026-12-24T06:20:21Z, 21 s after the grants |
| Official records | read again: same severities, no exploitation. The committed ones are valid until 2026-12-30T14:16:37Z |
| Supplier's advisories | the 30 that affect the base are the same as in docs 73 and 74 |
| Base identity | index, `linux/amd64` manifest, configuration and layers still served; the signed statements verify again |
| Environments | both require the owner's review, forbid self-review, give administrators no bypass and accept only `main` |
| Other runs | no active run of `candidate` |

**Not guaranteed:** that the snapshot stays available until the end (doc 74 §2). If it disappears, the run refuses; there is no
fallback to another one.

## 3. The campaign is bound to one reviewed commit

A commit cannot contain its own identifier, so the binding has three steps:

1. **Review:** the reviewed head is the last commit of this pull request.
2. **After the merge:** the merge commit must have the same tree as that head. Its full identifier is then given to the owner and
   named in the dispatch authorization.
3. **Before each approval:** the run's commit must be that one, and SG3 in it must have the hash below. Otherwise the run is not
   approved. Nothing else is merged into `main` during the campaign, except its closing.

The jobs check out the run's own commit, and the provenance records it. The table lists every module the run loads that the
anchor's verifier pin does **not** cover. A test compares it with the files and fails if one changes or is missing.

| Module | SHA-256 |
|---|---|
| `tools/security/evidence_sanitizer.py` | `448e1da153c56f6a07c598b838c86fe414f9df3de72a89a2bd4b6d03886e8de6` |
| `tools/security/gate/build_pipeline.py` | `952c5e9996e5c2a306d1e2db46b902454bb185002419efdb697220e4d21b2b15` |
| `tools/security/gate/candidate_run.py` | `a0ad2aa2a71a0df5565a68eab32a4b80002a96c5847aa0d14f98a46ebb3d94fe` |
| `tools/security/gate/guard.py` | `aa5cb0b906f1bf2343dafcf3551faab305053aa899bb966f2ac7f21631b681e7` |
| `tools/security/gate/metrics.py` | `3e9e5994a37cf759e87574b39080d07dc3160531e2836ee75c58a1129b03793b` |
| `tools/security/gate/runner_trust.py` | `693c6b6d754d35d6f33f6966e75b8470407e04c930c1fc094914915c68e934f2` |
| `tools/security/gate/sg0_acquire.py` | `e1a57b840db20883bc864552d0df64d217b77ca2909dd24925fcb02e428a3691` |
| `tools/security/gate/sg1_inspect.py` | `fd5858624078e904935c48ea96c1ae867ab2146189183b1a11586944d00344a5` |
| `tools/security/gate/sg2_build.py` | `32d40858701ba3071b721ac0d0c534f15ca0f131ee48c8c3afca0f3b00c9a925` |
| `tools/security/gate/sg3_image.py` | `39a058b72802da2b4ac99ab8ac94c9086162cb40cc0251cbb10cb9389f6936d5` |
| `tools/security/gate/supplementary.py` | `76e5f76d110b69048f2e20a9f729c8af1ef672c9a15b6d24c21b069f68dcaed6` |
| `tools/security/gate/unknown_severity.py` | `cc3874ee8a0e6870becaaf37b246622692aa61ae907692f622a622fa4a14aa8f` |
| `tools/security/patterns.py` | `22a2abb7b20530b06e35134755f9d069d8c4fe74632f39cb151466dd0f1b1b0a` |

```
git rev-parse <merge>^{tree} <reviewed head>^{tree}                       # must be equal
gh run view <run ID> --json headSha                                       # must be <merge>
git show <run commit>:tools/security/gate/sg3_image.py | sha256sum        # must be 39a058b7…
```

**Limits.** Step 3 is a check by the agent and the owner, not an automatic refusal by the workflow. SG3 also writes its own hash in its
result, but the run publishes only the hash of that result. The commit is therefore what proves which SG3 ran. An automatic control is
backlog item GATE-PIN (§6).

## 4. Time plan and V1/V2

The limits and the margin are those of window A (doc 74 §3):

| Limit | UTC | Brasília |
|---|---|---|
| Recommended latest first dispatch [E] | 2026-12-23 22:00 | 19:00 |
| Last job approval or start (a job may take 4 h) | 2026-12-24 02:20 | 23:20 |
| End of the grants | 2026-12-24 06:20 | 03:20 |

The V1/V2 plan is the one of doc 74 §3, unchanged: two runs and six jobs, each started by an approval of the owner; the re-runs of steps
2 and 3 are part of the test and need authorization. Two to three hours in all [E]. **The database import, the scans and the
execution have never completed on the real runner, so this is an estimate and they may still fail.**

- The first build is a new run. Runs 51333499319, 51337340974 and 51358449678 are never rerun.
- No automatic retry. Any unexpected result stops the campaign.
- If SG3 refuses again, its message now names the entry (doc 76 §1).

## 5. Closing, and R1

- **Closing:** when V1 and V2 end, or at the first stop, a pull request with a new policy (approvals disabled, no grant) and anchor
  sequence 10. If it is late, from 06:20Z every run is refused before any pull or build.
- **If window B is missed:** a new window needs the next snapshot, expected at about 06:20Z on 2026-12-24 [H], with a new policy and
  sequence.
- **R1 stays blocked.** As in doc 74 §5, the policy does not separate candidates. The control is not to approve any run that is not
  of `probe-b2`; SG1 would also refuse R1, which has no triage.

## 6. Backlog: required before the operational authorization of R1

Decided by the owner on 2026-12-23 and recorded in doc 04:

| Item | What is missing |
|---|---|
| GATE-PIN | the modules of §3 enter the chain of trust, so that the anchor detects a change in any of them. Doc 76 §5 named seven; the complete list is the thirteen above |
| CI-CRYPTO | CI must run the 4 cryptographic tests of the image signature and fail if they are skipped (doc 74 §6) |

Neither changes the probe campaign. Each needs its own pull request and authorization.

## 7. Tests

New `tests/test_policy_1_5_3.py` (10): exact digest and grants; window inside every validity; edges to the second; another
snapshot, another tool or no anchor refused; the module table of §3; the committed recipe passes every authorization inside the
window and stops at the hash of the fake database; outside it, nothing is pulled or built. The 1.5.2 tests run on 1.5.2 rebuilt from
the committed file. Deliberate defects in the policy, anchor, locator, recipe, modules and R1 specification: 22 of 22 caught [M].

## 8. Next, each with its own authorization

1. Merge of this pull request, by the owner.
2. First dispatch of `probe-b2`, by about 22:00Z, naming the merge commit.
3. Closing pull request.
