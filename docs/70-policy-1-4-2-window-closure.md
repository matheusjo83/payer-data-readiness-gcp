# 70. Policy 1.4.2 and anchor sequence 4 (PR D): run window closed

Status: **closure prepared; it takes effect only with the owner's merge**. Authorized by the owner on 2026-12-23 (doc 05,
"Window closure"), from `main` `4f666b1`. Nothing was pulled, built, scanned or run.

## 1. Why now

The base image of the probe is blocked (doc 69 §5), so no useful run is possible in the window of policy 1.4.1 (doc 66).
An open window without a use is only exposure, so it is closed before it expires.

## 2. Contents

**Policy 1.4.2** (`a69ba2e0b9878492097cb3d803c171433cd1b380728cdbfce050eba3d23bd84a`):

- `approval.enabled` is false, with a new `disabled_reason`;
- `tool_grants` is empty: the four temporary grants of the scanner are removed;
- everything else is unchanged. A test compares it with 1.4.0, the policy before the window: only the version, the
  description and the reason differ.

The build and pull authorizations of 1.4.0 stay. They are declarative: without approvals and grants, the pipeline refuses
before any pull or build.

**Anchor sequence 4** (version `1.3.0`) pins 1.4.2 and supersedes 1.4.1 (`f4c16071…`), 1.4.0 (`37a3632a…`) and 1.3.0
(`f18f1eba…`). The approver, environment, verifier pin (`cb00427f…`), runner requirements and pin expiry are unchanged.

**Unchanged:** thresholds, gates, verifier bundle, workflows, candidate specifications and triage. The database locator
`security/vulnerability-db.json` stays as an inert reference: without a grant it authorizes nothing, and the next window
must replace it.

## 3. Effect

| Moment | State |
|---|---|
| Until the merge | 1.4.1 is still active. A run needs a dispatch and both approvals by the owner; none is pending |
| After the merge | a new run is refused before any pull or build (`tool_not_authorized`); an execution is refused by SG4 (`approvals_disabled`), even with a record made during the window |
| `2026-12-24T06:20:21Z` | the grants of 1.4.1 expire by themselves, merged or not. Without the merge, approvals would stay enabled |

**Going back is refused:** an anchor with an earlier sequence fails the history check (`trust_rollback`), and 1.4.1 is
listed as superseded. A new window needs a new policy, a new database snapshot and anchor sequence 5 or later, each
approved by the owner.

## 4. R1, recorded separately

R1 (DuckDB D) **stays blocked**. This change neither unblocks it nor changes its specification.

- It uses the same blocked runtime base, and its `triage` stays `null`.
- A new base for the probe would not serve R1 automatically: R1 installs a wheel built for Python 3.12 and glibc, and
  loads `libstdc++`. Its base needs its own analysis and authorization.
- Consequence: V3 has no date, and the probe and R1 no longer share a run window by default.

## 5. Tests

- New `tests/test_policy_1_4_2.py`: exact digest; inert state; equal to 1.4.0 except the texts; every scanner action
  refused even under the anchor; a run refused before any pull or build at a time inside the old window; a valid record
  with its exact approval, accepted under a synthetic open policy, refused under this one.
- `tests/test_trust_anchor_gcp.py`: sequences 1 to 4 load in order; a return to sequence 3, 2 or 1 is refused.
- The 1.4.1 tests run on 1.4.1 rebuilt from the committed file and checked by its digest, as already done for 1.4.0.
- Mutation check: 12 mutants of the policy and the anchor, all caught. For policy mutants the pinned digest was updated
  too, so the digest test alone does not count.

## 6. Next steps (each needs the owner)

1. Review and merge this PR.
2. Decide on a new base for the probe. That is a separate proposal; nothing of it is in this PR.
3. Decide on R1 separately (§4).
