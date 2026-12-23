# 66. Policy 1.4.1, database locator and anchor sequence 3 (PR C of the campaign)

Status: **run window, opened only by the owner's merge**. Preparation authorized by the owner on 2026-12-22 (doc 05,
"PR C"), from `main` `e7828b4`. Merge and dispatch each need their own authorization. Nothing was pulled, built,
scanned or run, and no database was downloaded.

## 1. Go or no-go (2026-12-23T12:20Z): go

| Check | Value | Label |
|---|---|---|
| `main` | `e7828b4`, CI 50928347109 green, no open PR, 0 scheduled runs, 0 `candidate` runs | M |
| Listing read at 12:20:42Z (HTTP 200, no redirect) | `v6.1.11`, built `2026-12-23T06:20:21Z`, path `vulnerability-db_v6.1.11_2026-12-23T00:18:35Z_1798006821.tar.zst`, SHA-256 `f5ff66784f60a71d5f4137e0f2cbb8b8e53798a3ccbe85f587c7d8de7c7a4b77` | M |
| Snapshot and grants end | `2026-12-24T06:20:21Z` (built + 24 h) | M |
| Last job start (end − 4 h job limit) | `2026-12-24T02:20:21Z` | M (arithmetic) |
| Merge at about 13:30Z: probe ends | about 15:30Z | E |
| R1, one run of 3–8.5 h (doc 64 §3) ends | about 18:30Z to 00:00Z | E |
| Margin before expiry, for the shutdown (PR D) | at least about 6 h | E |

**Latest useful merge: about 20:00Z (17:00 local) [E].** The probe takes up to 2 h. The R1 build job may use its
full 4 h, and the R1 execute job must still start by 02:20Z. After that hour, prefer a new snapshot (PR C′). An R1
retry fits only if both of its jobs start by 02:20Z.

## 2. Contents

**Policy 1.4.1** (`f4c1607163b8aed472cbe51cd1a0dd3d5e2fc74e67362e903a2ec5cfe3211628`) is 1.4.0 (`37a3632a…`) plus the
run window only. A test removes the window and gets back the 1.4.0 digest.

- `approval.enabled` is true, and the obsolete `disabled_reason` is removed.
- Four grants of the pinned scanner (`anchore/grype:v0.122.1@sha256:66158370…`), purpose `image-scan`:

  | Action | Network | Database |
  |---|---|---|
  | `pull` | yes | — |
  | `db-update` | yes | — |
  | `artifact-read` | no | — |
  | `tool-execution` | no | the snapshot of §1, by SHA-256 and `built` |

  All four are valid from `2026-12-23T12:00:00Z` to `2026-12-24T06:20:21Z`.

**Locator** `security/vulnerability-db.json`: the same snapshot, from the same listing read.

**Anchor sequence 3** (version `1.2.0`): pins 1.4.1 and supersedes `37a3632a…` and `f18f1eba…`. The approver,
environment, verifier pin (`cb00427f…`) and runner are unchanged. Thresholds, gates, verifier bundle and workflows are
unchanged.

## 3. What the window does and does not allow

- **Only the `candidate` workflow on `main`** can use the grants. They need the runner anchor that pins this policy.
  The images workflow and local scripts have no trust configuration, so the scanner stays refused there
  (`trust_root_not_configured`).
- **An execution still needs** both environment approvals by the owner, the second bound to image, run and attempt,
  then SG4 and SG5. Enabling approvals approves nothing by itself.
- **Expiry needs no action.** From `2026-12-24T06:20:21Z` any run is refused before a pull or build
  (`tool_not_authorized`), even if PR D is late. PR D (approvals disabled, grants removed, anchor sequence 4) is still
  due when the campaign ends.

## 4. Tests

- `tests/test_policy_1_4_1.py`: exact digest, grants, locator and window edges. The probe with the committed policy and
  fake tools passes every authorization inside the window and stops at the hash of the fake database. Outside the
  window it is refused before any pull or build. Clocks are fixed, so the result does not depend on the day.
- `gate_fixtures.committed_state`: a committed policy is either inert or one complete, bounded window. Tests that
  required approvals to be disabled now use this check, and still show that a disabled policy, or one the anchor does
  not pin, refuses.
- The 1.4.0 tests run on 1.4.0 rebuilt from the committed file and checked by digest.
- Mutation check: 19 mutants, all caught. For policy mutants the pinned digest was updated too, so the digest test alone
  does not count.

## 5. Next steps (each needs the owner)

1. Merge this PR by about 20:00Z on 2026-12-23.
2. Dispatch the probe (V1, V2; doc 57 §4), then R1 (V3).
3. PR D.
