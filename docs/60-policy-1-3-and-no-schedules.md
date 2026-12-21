# 60. Policy 1.3.0 and the no-schedule rule

Status: **implemented offline** (2026-12-21). Authorized by the owner on 2026-12-21: the policy PR (contract 1.3, OSV
advisory source, source and tool artifact types, R1 build authorization), together with a rule that forbids
scheduled pipeline runs. Nothing built, pulled, scanned or run. USD 0.00.

## 1. Policy 1.2.1 → 1.3.0 (`tools/security/gate/policy.json`)

| Field | 1.2.1 | 1.3.0 | Why |
|---|---|---|---|
| `approval.contract` | `pdr.signed-authorization/1.2` | `pdr.signed-authorization/1.3` | gate 1.9.0 refuses every record whose policy names another contract (`contract_not_in_policy`, doc 59 §2) |
| `advisory_sources` | absent | `["https://api.osv.dev/v1/query"]` | the supplementary query refuses before any network call unless its endpoint is listed (doc 59 §3) |
| `artifact_types.source-archive` | absent | 12 origins, each one repository's `/archive/` path (plus `ftp.postgresql.org/pub/source/`); `pinned_in_trusted_lock` | the 13 source archives of the R1 lock (doc 58 §6) |
| `artifact_types.native-tool` | absent | `github.com/microsoft/vcpkg-tool/releases/download/`; `pinned_in_trusted_lock` | the vcpkg tool binary used in the build stage only |
| `artifact_types.wheel` | unchanged | unchanged | the 10 build wheels already match `files.pythonhosted.org/` |
| `build_authorizations` | `[]` | one entry: image `pdr-candidate/duckdb-d:1.5.6`, Dockerfile SHA-256 `a5fd7341…85c68ba`, review findings `indirect` (line 9) and `pip-hashed` (line 14) acknowledged | the held-out R1 Dockerfile (doc 58 §7); identity re-checked against commit `89e6ee02` and the cached copy |

Unchanged on purpose: `approval.enabled` false; `tool_grants`, `prebuilt_images`, `pull_authorizations`,
`host_load_approved` empty; `tool_authorizations` actions empty; every block, threshold and blocked artifact.
The origins are the narrowest prefixes that admit the lock: another repository of the same owner, another owner,
plain HTTP or `codeload.github.com` are refused (`tests/test_policy_1_3.py`).

**What this policy allows once merged:** SG0 can accept the R1 inputs; SG2 can accept the build of that one
Dockerfile byte-for-byte (any other content or image name is `build_not_authorized`). **What it still refuses:**
any scan (no tool grant), any execution or approval (approvals disabled, no anchor), any pull.

**Deviation from the proposal (scanner grants left out).** A grant is valid for at most 24 h and a scan grant must
pin the exact vulnerability-database snapshot (`policy.py`, `MAX_GRANT_HOURS`; doc 48 §7). No run is scheduled and
no snapshot exists, so a grant written now would expire unused. The grants belong to the PR that authorizes a
specific run, written less than 24 h before it.

**Dockerfile reintegration is a separate PR.** The `images` check judges a pull request with the policy of its base
commit (a pull request cannot change the policy that judges it). In this PR the base still has no build
authorization, so adding the Dockerfile here would fail with `build_not_authorized`, as PR #37 did. After this PR
is merged, a PR that adds only `candidates/duckdb-d/Dockerfile` (blob `bf633de7`) is judged by policy 1.3.0.

## 2. No scheduled pipeline runs (`tools/checks/check_workflows.py`, rule W4)

Owner request (2026-12-21): remove every scheduled pipeline run from the project.

Read-only survey [M]: the active workflows (`ci`, `images`, `candidate`) have no `schedule` trigger and never had one
in the history of `.github/`; the GitHub API lists 0 runs with event `schedule`. Templates were already covered
(T1: `workflow_dispatch` only). Active workflows were not, so a `cron` could have been added with every check green.

Change: W4 reports any `schedule` trigger in an active workflow; two mutation tests (added next to other triggers,
and as the only trigger). Nothing to remove.

Kept, by recommendation: the Cloud Scheduler job of the watchdog module (`infra/terraform/modules/watchdog`). It is
a cost safeguard that deletes forgotten campaign resources, not a pipeline; it was never applied (real watchdog not
authorized). Removing it is an owner decision.

Stale comment, not changed: `.github/workflows/images.yml` line 5 still says `build_authorizations` is "empty
today". Workflow files can only be changed by the owner (the automation token has no `workflow` scope).

## 3. Next (owner-gated)

Dockerfile reintegration PR; environment `gcp-candidate-build`; template v2 install; anchor; a run-authorization
PR with the scanner grants and the DB snapshot; V1–V3.
