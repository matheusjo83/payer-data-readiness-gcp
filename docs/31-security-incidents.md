# 31. Security incident register

Status: 2026-12-11. Formal record of unintended exposures (A-10 §3, §4). Identifiers and
credential values are **never** repeated here, not even in part.

## INC-2026-12-11-01: real spike project identifier published

| Field | Record |
|---|---|
| What | the real identifier of the (already deleted) G-08 spike project appeared as test data in `tests/test_s01.py` |
| Class | unintended exposure of infrastructure metadata. A project identifier is not an authentication credential |
| Where | commit `65b4eaa` on branch `v0.3.0-offline`, pushed to the public repository on 2026-12-11 |
| How | the author copied a real value from local state into a test fixture; `check_repo` had no rule for spike identifiers |
| Detection | the pre-release history scan of A-09 §12 (same day) |
| Correction | `ac0f000` replaced it with a synthetic identifier. `check_repo` gained the rule "real-looking spike project id" (`pdr-<spike>-<6 hex>` outside a short placeholder list), with a regression test (`tests/test_check_repo.py::SpikeIds`) |
| State of the project | DELETE_REQUESTED, billing disabled since 2026-12-11 (`docs/evidence/v0.3.0/g08/inventory-after-cleanup.json`). DELETE_REQUESTED is not final deletion; the project is not restored |
| Current trees | 0 real-looking spike identifiers in the trees of `origin/main`, `origin/v0.3.0-offline` and `origin/v0.4.0-offline` (checked 2026-12-11 with `git grep` and the `check_repo` rule) |
| `main` | integrated by squash (`8f7a94e`): `main` does not contain `65b4eaa` in its history |
| Still reachable | `65b4eaa` stays in the history of the remote branch `v0.3.0-offline` **and** of `refs/pull/1/head` (GitHub keeps the head of a merged pull request). Clones, forks, caches and archives made before the correction may hold it |
| History rewrite | not done and not allowed (AGENTS.md) |
| Full history review | every commit of every branch and tag, including all 23 historical versions of the `.gz` evidence files: no other real spike identifier, token, key, billing identifier or personal e-mail. Pre-existing and low severity: early commits on `main` (v0.1/v0.2) contain a local home path with the OS user name, which equals the public GitHub handle; absent from the current tree |

**Recommendation on deleting the remote branch `v0.3.0-offline`.** No work depends on it: its tree
equals `main` at `8f7a94e`, and PR #1 is merged. Deleting it would remove a visible pointer to
`65b4eaa`, but the commit would stay reachable through `refs/pull/1/head`. Deletion also does not
remove commits already fetched, cached or indexed elsewhere. The security benefit is marginal.
Deletion is plain branch hygiene, which the owner may choose; it is not a remedy. It was not done.

## INC-2026-12-11-02: partial display of an access token during S-01

| Field | Record |
|---|---|
| What | while inspecting a DuckDB HTTP debug log during S-01, the agent printed the first part of the log line, which included the beginning of a bearer token, into the agent session's tool output |
| Scope | the agent session (local transcript and whatever the agent platform records). **Not** written to any repository file, not pushed: the published history has 0 access-token matches (all branches and tags) |
| Token | short-lived access token of an impersonated S-01 service account; lifetime 300 s; scope cloud-platform as granted to that service account (bucket-scoped object roles only) |
| State at exposure | the token had already expired (issued about 22:07:46Z with a 300 s lifetime; displayed after 22:28Z) |
| Further barriers | the service account was deleted in cleanup (22:41Z) and the project is DELETE_REQUESTED. **Not** revoked: S-01 showed that the OAuth revoke endpoint does not revoke impersonated service-account access tokens (HTTP 400) |
| Distinctions | *expiry*: the token itself stops being accepted (Cloud Storage accepted it until about exp + 20 s in S-01); *identity deletion*: no new tokens and no access through it; *permission removal*: access denied after IAM propagation; *revocation*: invalidation before expiry, which was not available here |
| Local files | the DuckDB HTTP debug logs (mode 600) were summarized without tokens and deleted. Deleting them does not remove the session transcript or any external record |
| Root cause | DuckDB 1.5.6 HTTP logging writes request headers, including `Authorization`, in clear; the inspection printed raw log lines |

Corrective controls (`tools/security/credential_guard.py`, used by `tools/s01/client.py`):

- **Logging off by default.** DuckDB HTTP logging is off by default. SQL that enables it is refused
  inside programs. When a program asks for the debug log, every entry is redacted (the
  `Authorization` header included) and verified before it is written, mode 600.
- **What is redacted and checked.** stdout, stderr, exception text and result rows. Detection
  covers exact values, any fragment of 12 or more characters of a known token, and credential
  shapes even for unknown tokens: OAuth tokens, `Authorization`/`Bearer` headers, `access_token=`,
  `BEARER_TOKEN '…'` in SQL. If anything remains after redaction, the output is refused
  (`CredentialExposure`, which never carries the value).
- **Places checked.** Temporary directories, logs, dumps and traces, plain and `.gz`, as well as a
  process's command line and environment (`/proc`).
- **Token passing.** Tokens are passed on stdin. This keeps them out of argv and the environment;
  it is not by itself a guarantee, hence the checks above.
- **Regression tests.** `tests/test_credential_guard.py` uses synthetic tokens only. It includes a
  local HTTP server that receives the real `Authorization` header while the test asserts the header
  never reaches the log, the output, the temporary directory, argv or the environment.
- **Agent practice.** Never print raw HTTP debug logs. Inspect them only through a parser that
  hashes or redacts header values, which is how the S-01 log summary was produced.
