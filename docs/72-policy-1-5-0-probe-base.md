# 72. Policy 1.5.0 and anchor sequence 6: new base of the B2 probe

Status: **prepared; it takes effect only with the owner's merge**. Authorized by the owner on 2026-12-23 (doc 05, "Policy
for the new probe base"), from `main` `8088d0e`. Offline: nothing was pulled, built, scanned or run.

## 1. Contents

**Policy 1.5.0** (`e0dd75951144980e0a8ef7624115ee96f04b9f4f14c411e9215a6ee1a15e90ff`) differs from 1.4.2 in two entries,
besides the version, the texts and the reasons (tested):

| Entry | 1.4.2 | 1.5.0 |
|---|---|---|
| Build of `pdr-candidate/probe-b2:1` | recipe `02e2da8d…`, on the base blocked by doc 69 | recipe `6af6e1df…` (section 2), and no other |
| Candidate bases that may be pulled | the two bases of R1, one shared with the probe | the same two, for R1 only, plus the new one |

Approvals stay disabled and there is no tool grant. Thresholds, gates SG0 to SG5, verifier 1.10.0, workflows, specifications
and triage are unchanged.

**Anchor 1.5.0, sequence 6**, pins this policy and adds 1.4.2 (`a69ba2e0…`) to the superseded ones. The verifier pin, the
superseded verifier, the approver, the environment and the pin's expiry (2027-01-31) are unchanged. A return to an earlier
sequence is refused.

## 2. What is pinned

| Item | Value |
|---|---|
| Reference | `cgr.dev/chainguard/python:latest@sha256:e4f5806c31dcca9ad007ed4a938c2631db164e0e8947a20e086607ca772c668f` |
| Platform | `linux/amd64`: manifest `sha256:4bdbf00670dc1b4a4f1060149d8e098fd1ce06583686a89d17a58a43686a566a` |
| Dockerfile | SHA-256 `6af6e1df7c01078850e34a8e02b76dadda6e6f571d029897ac226b4dc52c7506`, 222 bytes |

The digest is the multi-platform index. It fixes the platform's manifest too, because the index names it by digest; both
hashes were recomputed from the registry's documents saved on 2026-12-23 [M]. `latest` is only a label here: with a digest,
Docker does not use the tag. The specification of the probe already asks for `linux/amd64`, and the pull does too.

The proposed Dockerfile, quoted so that its hash can be checked. **It is not in `candidates/`; it belongs to the next PR.**

```dockerfile
FROM cgr.dev/chainguard/python:latest@sha256:e4f5806c31dcca9ad007ed4a938c2631db164e0e8947a20e086607ca772c668f
COPY probe.py inventory.json /opt/probe/
USER 10001
ENTRYPOINT ["/usr/bin/python", "-I", "/opt/probe/probe.py"]
```

SG2 finds nothing to block or review in it, and it has no `RUN`. One byte more, another user, digest or image name is
refused. `ENTRYPOINT` replaces `CMD` because this base has its own entry point, the Python interpreter.

## 3. Scope of the authorizations

| Authorization | Now | Needed for a run |
|---|---|---|
| Pull of the base | this digest, purpose `candidate-base` | the same |
| Build | this recipe, this image name | the same |
| Scanner: pull, database, artifact read, execution | **none** | four grants in one window of at most 24 h, bound to one database snapshot |
| Approvals | **disabled** | enabled by that window's policy |
| Execution | **none** | both environment approvals by the owner, per run and attempt, and SG4/SG5 |

Without the last three rows the pipeline refuses before any pull or build (tested). They need their own policy, anchor
sequence 7 or later and database locator.

Between this merge and the next PR, the Dockerfile on `main` is the old one, which is no longer authorized. That is
intended: its base is blocked, and it cannot be built even in a window.

## 4. The 7 days of the vulnerability records

An evaluation of an Unknown finding rests on official records of at most 7 days (doc 71 §3). SG1 runs in **every** build
of the candidate: in the build job, and again in the rebuild after the second approval. The records must still be valid
at that last moment, and each new run or repetition checks them again. Two other limits apply: the scanner's database (24 h)
and the policy pin (2027-01-31).

| Campaign | Records to keep fresh | Consequence |
|---|---|---|
| Probe, V1 and V2 | at least 3 CVEs, 6 records, from public metadata; the first scan may show more | both validations in the same window, inside the 7 days |
| R1 (V3) | unknown until its compiled components are scanned; its specification has no triage file | blocked; it needs its own collection, near its own window |
| HAPI | 1 CVE, 2 records (scans of v0.3.0 and v0.4.0) | collected when that campaign has a date, not before |
| PostgreSQL base and legacy-db | 5 CVEs, 10 records, the same in both (scans of v0.3.0) | the same; one collection can serve both if they run together |

Planning rules, with D as the time of the oldest record:

1. Collect last: prepare the recipe and the High triage first, then the records, then open the PR.
2. Aim to finish the runs by **D + 5 days** [E], which leaves two for a failed run or a late approval.
3. If the window would end after D + 7, collect again in the window's own PR. Unchanged scores need only new files,
   hashes and dates. A changed score needs a new evaluation, and a Critical or exploited one stops the campaign.
4. A repetition after D + 7 needs a PR with new records first, even if nothing else changed.
5. Do not collect for a campaign that has no date: the records would expire unused.

So the next PR should be opened only when the owner can foresee its window within about three days [E]. For example,
records of 2026-12-28 would serve runs until 2027-01-04, with a target of 2027-01-02. The cost is one more short PR per
delay, not money. The limit is not relaxed here.

## 5. Not verified, or open

- The digest's availability was checked on 2026-12-23 from public metadata, not again in this change. The supplier's free
  tier offers only the `latest` tags; if the digest disappeared, the pull would fail and nothing would be built.
- The base's signature and provenance exist but were not verified cryptographically.
- No build or scan of this recipe has ever run. Findings, including new Criticals, may still block it.
- Besides the Unknown findings, the base has High ones (among them libexpat) that need individual triage in the next PR.

## 6. R1

**Blocked and unchanged.** Its build authorization and its two bases are the ones of 1.4.2. The new base has Python 3.15 and
does not fit R1, which needs Python 3.12 (doc 70 §4).

## 7. Tests

New `tests/test_policy_1_5.py` (10): exact digest and inert state; difference to 1.4.2; exact recipe; pull scope; platform;
the recipe absent from this change; refusal without a window; in a synthetic window, only the new base is pulled and the old
recipe is refused; the `images` check would accept this recipe under 1.5.0 and refuse it under 1.4.2. The 1.4.2 tests now
run on 1.4.2 rebuilt from the committed policy and checked by its digest. 19 mutations of the policy and anchor, each caught;
for policy mutants the pinned digest was updated too, so the digest test alone does not count.

## 8. Next, each with its own authorization

1. Merge of this PR.
2. The Dockerfile, the High triage and the Unknown records (section 4).
3. A window: policy, anchor sequence 7, database locator; then the dispatch for V1 and V2.
