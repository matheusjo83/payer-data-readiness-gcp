# 31. Security incident register

Status: 2026-12-13 (A-15 entries; A-16.1 assessment). Formal record of unintended exposures (A-10 §3, §4). Identifiers and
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

## INC-2026-12-13-01: resource identifiers in published spike evidence (A-15)

| Field | Record |
|---|---|
| What | random resource identifiers (UUID shape) kept in published evidence: the id of a deleted spike **budget** (S-02 `cleanup.log`, and its creation line in `gcloud-journal.jsonl`; the same kind of value in G-08 `cleanup.log` and journal), a Firestore database `uid` (G-08 journal and `iam-snapshot.json`), and long-running operation names (G-08 and S-02 journals) |
| Class | unintended exposure of infrastructure **metadata**. None is a credential; every resource named is deleted (budgets deleted, projects DELETE_REQUESTED) |
| Where | `docs/evidence/v0.3.0/g08/` (since `8f7a94e`) and `docs/evidence/v0.4.0/s02/` (since `024d9ee`), on `main` and in the v0.3.0/v0.4.0 tags and releases |
| How | the repository sanitizer has no rule for random resource ids; the S-02 cleanup redacted the id in the command line but not in gcloud's "Deleted budget [...]" echo |
| Detection | A-15 review, with the EEF scanner (its GCP pack redacts UUIDs). Values are **not repeated** here or in any EEF output |
| Correction | EEF outputs never carry them (GCP pack rule `resource uuid`; retrospective builders do not copy log text). Original evidence is not modified (it is the preserved source; changing it is an owner decision) |
| History rewrite | not done and not allowed |
| Recommendation (owner) | low severity. Optional: add a `resource uuid` rule to `tools/security/patterns.py` for future evidence (needs an allowlist for DuckLake file names, which are random UUIDs of synthetic data and not sensitive) |

## INC-2026-12-13-02: caller IP address in published G-08 evidence (A-15)

| Field | Record |
|---|---|
| What | a public (globally routable) IPv4 address in the `callerIp` field of audit-log entries printed in `docs/evidence/v0.3.0/g08/gcloud-journal.jsonl` (2 occurrences of one value). It is most likely the public address of the network the owner ran gcloud from |
| Class | exposure of a network identifier that can be **personal data**. Not a credential |
| Where | since `8f7a94e` (v0.3.0) on `main`, the v0.3.0 and v0.4.0 tags and releases, and the remote branch histories |
| How | the audit-log read printed full entries into the journal; the repository sanitizer and `check_repo` have no IP rule (a plain IPv4 rule matches version strings such as kernel and Java versions) |
| Detection | A-15 review, EEF scanner (`ipv4`), classified as globally routable without printing it. The value is **not repeated** here |
| Correction | none applied to the original file in A-15 (preserved evidence; modifying it, and the release assets, is an owner decision). EEF outputs do not contain it (scanned clean) |
| History rewrite | not done and not allowed; a current-tree redaction would not remove it from history, tags, releases, forks or caches |
| Recommendation (owner) | decide whether to (a) accept it (if the address is dynamic or shared, impact is low), or (b) authorize a redaction of the current tree and release assets in a separate change, keeping a note of the transformation. For future campaigns: never print raw audit entries; keep only method, status and counts (as `audit-summary.json` does) |

## A-16.1 assessment of INC-2026-12-13-01 and -02 (2026-12-13)

Done before ADR 0015 acceptance and the kit publication. No value is repeated here, in logs or in
commits. The full Git history (all branches and tags) was searched for public IPv4/IPv6 addresses
and e-mail addresses (counts only).

| Aspect | INC-2026-12-13-01: resource identifiers | INC-2026-12-13-02: caller IP |
|---|---|---|
| Nature | random UUID-shaped ids: deleted spike budgets, a Firestore database `uid`, long-running operation names, a Cloud SQL operation name. Billing account, project ids and numbers next to them are already placeholders | one public, globally routable IPv4 address in the `callerIp` field of two audit-log entries. Same entries: `principalEmail` is a placeholder; user agent is a generic library string |
| Sensitivity | low: not credentials; every resource is deleted (budgets deleted, projects DELETE_REQUESTED); no id grants access without authenticated rights on the owner's account | low to moderate: personal data (it can point to the owner's network, ISP and approximate location at that time), not a credential and not a special category of personal data; the owner is the data subject and the publisher |
| Files | `docs/evidence/v0.3.0/g08/{cleanup.log,gcloud-journal.jsonl,iam-snapshot.json}`, `docs/evidence/v0.4.0/s02/{cleanup.log,gcloud-journal.jsonl}` | `docs/evidence/v0.3.0/g08/gcloud-journal.jsonl` only (1 distinct value, 2 occurrences) |
| Reach | public repository: `main`, branches `v0.3.0-offline`/`v0.4.0-offline`/`eef-offline`, tags `v0.3.0` and `v0.4.0` (their source archives); no release asset carries the file | same: public since 2026-12-11 (commit `8f7a94e` on `main`, `50f398e` on its branch); tags `v0.3.0`, `v0.4.0` |
| Current tree and history | present in both | present in both |
| Privacy and security impact | none practical: enumeration of deleted resources | possible correlation of the owner's connection with the experiment time; targeted probing of that address if it is still assigned. Residential addresses are often reassigned |
| Other findings of the sweep | none: no other public address in evidence except public pricing-page examples and version strings (false positives); no e-mail address; IPv6 matches only in code (`[::2]` slices, a known false positive of the kit 1.0.0 IPv6 rule) and synthetic tests | — |
| Remediation need | none required. EEF outputs and the kit never carry them (scanned clean); history rewrite is prohibited | not required for the kit publication: the kit contains no evidence. Optional for the owner (EEF-17): a separate, authorized change that redacts the value in the current tree, records the original SHA-256 and the transformation, and keeps measurements intact. It cannot remove the value from history, tags, source archives, forks or caches. A sanitized copy beside the unchanged original would not reduce exposure |

**Decision basis.** Both incidents are limited to metadata of low sensitivity. The only
personal data is the owner's own connection address, which is not a credential or a special
category of personal data. No original evidence has to change for the publication, so the
publication may proceed. Mitigations in place:
- EEF outputs redact UUIDs and IPs, and publication fails safe when sanitization cannot be
  proven;
- campaigns must not print raw audit entries (doc 31, INC-02 recommendation);
- these records do not repeat the values.

**Residual risk.** The values stay readable in public history, tags and source archives. The
owner decides on EEF-17. Removing a file from the current tree does not remove it from Git
history.

**A-19 update (2026-12-13).** EEF-17 option A implemented: the five files are redacted in the
current tree with typed placeholders, with one `SANITIZATION.json` per evidence directory
(original and new SHA-256, original commit, counts per rule); details in doc 37 §4. The values
are not repeated here. History, tags `v0.3.0`/`v0.4.0`, their source archives and release pages
are unchanged and still carry the values; the residual risk above stands for them.

**A-19.1 (2026-12-13).** PR #7 squash-merged as `94ffa0b`. The remediation fixes the current tree
only. Git history, tags `v0.3.0`/`v0.4.0`, the source archives of those releases and the PR #7
diff (its removed lines) still contain the original values; the merge does not remove that
historical exposure, and no history rewrite is authorized. Recurrence prevention (EEF-20) is a
mandatory requirement before the next authenticated campaign.

## A-11 review (2026-12-11)

- **INC-01, current state.** `refs/pull/1/head` remains accessible on GitHub. Through it, and
  through the remote branch `v0.3.0-offline` (kept, as the owner decided), the superseded commit
  stays reachable. No unsupported procedure was attempted to remove the pull-request ref. Public
  history is **not** clean of the incident and is not described as such.
- **Distinctions kept.** For INC-01 the exposed value is infrastructure metadata (a project id),
  not a credential. For INC-02 the exposed value was part of a short-lived access token. Four
  events are separate:
  - token expiry (natural end, ~1 h);
  - revocation: does not apply to impersonated tokens (S-01, [M]);
  - deletion of the identity: done with the project;
  - removal of the permission.

  Transcript persistence (the agent's own session record) is a separate exposure. It is not
  closed by any of the four.
- **Guard hardening.** Bypasses were evaluated: case, SQL comments, alternative settings and
  encoded tokens. Fixes and the remaining limits are in doc 33 §2. Fragments shorter than
  12 characters are still not recognised.
- **Low-severity finding: old local paths.** Early commits on `main` (v0.1/v0.2) contain a local
  home path that includes the OS user name. That name equals the public GitHub handle, so nothing
  new is disclosed. It is absent from the current tree. History is not rewritten for it; it is
  recorded here as a low-severity finding only.
