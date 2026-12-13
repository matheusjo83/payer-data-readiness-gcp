# EEF-17 sanitization proposal and EEF-18 regression case (A-17)

Status: EEF-17 option A **implemented in A-19** (§4); the rest of this document is the A-17
proposal, kept as written. In A-17 no original evidence, retrospective output, release asset, tag or
history is changed by A-17. The exposed values are not repeated in this document, in tests, logs
or commits. Incident records: doc 31 (INC-2026-12-13-01 resource identifiers, low; -02 caller IP,
low to moderate).

**Owner decision (A-18, 2026-12-13): option A** — sanitize the current public tree with a
provenance record, without any history rewrite. Implementation is a separate future change (step 1
of the resumption sequence in HANDOFF); nothing was changed in A-17 or A-18.

## 1. EEF-17: affected public evidence

| File | Incident | Referenced by |
|---|---|---|
| `docs/evidence/v0.3.0/g08/cleanup.log` | -01 | `docs/evidence/eef/retro/g08/{MANIFEST.json,cec.json,report.md,report.html}` |
| `docs/evidence/v0.3.0/g08/gcloud-journal.jsonl` | -01, -02 | same, plus doc 31 (path only) |
| `docs/evidence/v0.3.0/g08/iam-snapshot.json` | -01 | retro g08 outputs |
| `docs/evidence/v0.4.0/s02/cleanup.log` | -01 | `docs/evidence/eef/retro/s02/{MANIFEST.json,cec.json,report.md,report.html}` |
| `docs/evidence/v0.4.0/s02/gcloud-journal.jsonl` | -01 | retro s02 outputs |

The retrospective documents record each original's path and SHA-256 in `provenance.sources`.
`tests/test_eef_gcp.py::test_provenance_hashes_match_originals` checks those digests against the
files. The retrospective manifests hash every generated output (`content_sha256`). None of the
measured values (durations, case outcomes, WAL samples, costs) comes from the exposed fields.

## 2. Options

| Option | What changes | Exposure reduction | Integrity and provenance | Effort | Recommendation |
|---|---|---|---|---|---|
| A. Redact the current tree | replace each value in the five originals by a typed placeholder (`<resource-uuid>`, `<operation-id>`, `<caller-ip>`); add `docs/evidence/<release>/<spike>/SANITIZATION.json` with, per file, the original SHA-256 (already public in the retro documents), the new SHA-256, the rule, the count of replacements and the reason; regenerate `eef retro` outputs | current tree only. History, tags `v0.3.0`/`v0.4.0`, their source archives, forks and caches keep the values | the old digests stay verifiable against history (`git show <commit>:<path>`); the retro documents would cite the redacted file as `derived` with a link to the record; measurement fields byte-identical (to be checked by a test comparing every non-redacted line) | small: one PR, regenerated retro outputs, test changes below | **recommended if the owner wants the current tree clean** |
| B. Sanitized copies alongside | add `*.sanitized.*` copies; originals untouched | none (originals stay in the tree) | trivial | small | not recommended: no benefit |
| C. Accept | record the acceptance in doc 31 | none | unchanged | none | acceptable given the low sensitivity (A-16.1 assessment) |
| D. History removal | rewrite history, re-tag, ask GitHub to purge caches | partial (forks and caches remain) | breaks the published release and kit provenance (`eef-kit-v1.0.0` is tagged on `b232b6d`) | high | **excluded**: history rewrite is prohibited (AGENTS.md) |

### 2.1 Impact of option A

| Item | Impact |
|---|---|
| `tests/test_eef_gcp.py` provenance test | digests change: the retro builders would read the redacted files, so the regenerated documents carry the new SHA-256 and a `derived` role with the transformation note; the test stays as it is (it compares with the tree) |
| Retro manifests and reports | regenerated (`content_sha256` changes); `report.*` cite the same paths; contents identical apart from digests and generation metadata |
| Retrospective classification tests (S-02 counts, WAL samples, costs pending) | unchanged: no measured field is touched |
| Kit 1.0.0 and `eef-kit-v1.0.0` | unchanged: the kit contains no evidence |
| v0.3.0 / v0.4.0 release pages and tag archives | unchanged: they keep the values (an owner decision to edit release notes is separate; tag archives cannot be changed without re-tagging, which is excluded) |
| `check_provenance.py` | unaffected (it covers reuse records, not evidence digests) |
| Future evidence | a repository sanitizer rule for random resource ids (with a DuckLake allowlist) and for globally routable caller IPs, and the rule "never print raw audit entries" (already applied in `tools/s02b` matrix M10) |

### 2.2 Fixing the current tree is not removing history

Option A makes the next tree clean. Anyone with the repository history, a tag archive, a fork or
a cached page can still read the values. The A-16.1 assessment remains the basis: low
sensitivity, no credential, every named resource deleted. A-17 implements nothing of option A;
it needs the owner's choice (A or C) and its own authorization.

## 4. EEF-17 implementation (A-19, 2026-12-13)

| Item | Result |
|---|---|
| Tool | `tools/evidence/sanitize_eef17.py` (`--apply` once, `--check` for verification); offline, prints counts and digests only |
| Rules | in order: operation ids (project creation, service enablement, Cloud SQL `name`, opaque `operations/` names of 16 or more characters) to `<operation-id>`; remaining UUID-shaped ids to `<resource-uuid>`; globally routable IPv4 to `<caller-ip>` (private, reserved and documentation ranges kept). Scoped to the five files of §1 |
| Replacements | G-08 `cleanup.log` 5, `gcloud-journal.jsonl` 8 (including both caller IP occurrences), `iam-snapshot.json` 1; S-02 `cleanup.log` 1, `gcloud-journal.jsonl` 5. Lines changed: 5, 7, 1, 1, 4; line counts unchanged |
| Records | `docs/evidence/v0.3.0/g08/SANITIZATION.json`, `docs/evidence/v0.4.0/s02/SANITIZATION.json` (`pdr.sanitization/1.0`): per file the original SHA-256, the commit that holds the original (`d3b731b`, the `main` head before A-19), the new SHA-256, counts per rule, the reason and the scope note |
| Retrospective outputs | regenerated (`eef retro all`); the five files and the records are `provenance.sources` with role `derived` and a note citing the original SHA-256; one transformation line added; adapter `eef.providers.gcp` 1.0.0 → **1.0.1** (provenance roles only; S-01 outputs change only in the generator version and manifest digests). CSV files and charts are byte-identical: no measured value changed |
| Tests | `tests/test_eef17_sanitization.py` (11): synthetic rule cases, idempotence, record coverage, no residual value, JSON still parses, only redacted lines differ and every non-string JSON field and key path is identical to the original (Git object; skipped in a shallow clone), builder roles. `test_s02b` scope guard now allows exactly these seven paths |
| Unchanged | kit 1.0.0 (`eef/` shared parts and `dist/`; tar SHA-256 `70718580…`; K9 passes), Git history, tags `v0.3.0`/`v0.4.0` and their archives, release pages and assets |
| Still open (EEF-17, optional) | a repository sanitizer rule for random resource ids (with a DuckLake allowlist) and caller IPs for future evidence; not part of A-19 |

The values remain readable in history, tags, source archives, forks and caches (§2.2), and in
the diff of PR #7 (removed lines). PR #7 was squash-merged as `94ffa0b` and accepted in A-19.1.
The rule for future evidence is now backlog item EEF-20, a mandatory entry requirement for S-02B,
to be implemented in the next EEF-19 PR.

## 3. EEF-18: IPv6 false positive in kit 1.0.0

**Defect.** The kit's IPv6 rule (in `eef/core/sanitize.py`, part of the immutable kit) matches
Python slice syntax such as `[::2]`, reading `::2` as a compressed address. It was found in A-16.1
when scanning `runtime/pdr_step/shim.py`. Effect: a false finding on code, which blocks a
fail-safe publication of a file that contains such slices. No real exposure is hidden by it
(false positive, not false negative).

**Regression case** (`tests/test_eef18_regression.py`, synthetic inputs, addresses built at
runtime):

| Test | Asserts | State with kit 1.0.0 |
|---|---|---|
| `test_python_slices_are_not_ipv6_addresses` | slices `[::2]`, `[::-1]`, `[1::3]` give no `ipv6` finding | **expected failure** (documents the defect) |
| `test_the_known_false_positive_is_present_in_1_0_0` | the defect exists and the vendored kit is 1.0.0 | passes |
| `test_real_addresses_stay_detected` | a global address, a bracketed URL host and a link-local address with zone stay detected | passes (guard for any fix) |
| `test_documentation_and_loopback_stay_allowed` | `::1` and the documentation prefix stay allowed | passes |

When a kit 1.0.1 fixes the rule, the expected failure turns into an unexpected success and the
suite fails, which forces the marker's removal together with the kit update. A-17 does not
change the kit and does not create 1.0.1 (backlog EEF-18 keeps "PATCH candidate").
