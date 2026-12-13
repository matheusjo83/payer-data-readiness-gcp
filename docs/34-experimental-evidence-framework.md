# 34. Experimental Evidence Framework (EEF), A-14

Status: implemented offline on branch `eef-offline` (A-14). Decision: ADR 0015 (proposed).
Baseline: v0.4.0, main `024d9ee`, release
https://github.com/matheusjo83/payer-data-readiness-gcp/releases/tag/v0.4.0.

The EEF turns each experiment into one provider-neutral evidence document (the Common Evidence
Contract), then renders reports, charts, diagrams and a manifest from it. In A-14 it is
**offline only**: no GCP call, no API enabled, no new cost. Collectors read sanitized fixtures;
the G-08, S-01 and S-02 reports are **retrospective**, rebuilt from preserved evidence.

**Premise (A-14 complement, multicloud standardization).** The EEF must be adoptable later by
payer-data-readiness-aws and payer-data-readiness-azure without GCP dependencies. GCP is the
first reference implementation, not a universal architecture. This repository does not change
the AWS or Azure repositories and does not widen the operational or financial scope.

## 1. Architecture

| part | path | contents | depends on |
|---|---|---|---|
| Contracts | `eef/contracts/` | `cec-v1.schema.json` (`pdr.cec/1.0`), conventions, compatibility and evolution rules, generated field dictionary, `platform/` extension schemas (gcp v1; aws/azure placeholders) | nothing |
| Core | `eef/core/` | validator, contract rules, statuses, checkpoint runner, sanitizer and format safety, manifest, finance, assembler, reports, charts, diagrams, field dictionary, engineering-process extension | standard library, contracts, templates |
| Templates | `eef/templates/` | visual standard (`style.json`), diagram editorial layout, report stylesheet | nothing |
| Fixtures | `eef/fixtures/synthetic/` (neutral), `eef/fixtures/gcp/` (GCP collectors) | synthetic, sanitized; valid and invalid conformance documents with expected errors | contracts |
| Providers | `eef/providers/gcp/`, `eef/providers/_template/` | GCP catalogue, offline collectors, pattern pack, style, retrospective builders; template and adoption guide | core |
| Conformance | `eef/conformance/` | `run.py` (checks K1–K9), acceptance criteria | core, contracts, fixtures |
| Tools | `tools/eef/eef.py`, `tools/eef/package.py` | CLI (validate, report, retro, scan, dictionary, collectors-table, conformance, package); transfer kit builder | all of the above |

`eef.core` never imports a provider (checked by conformance K4 and a test).

## 2. Common Evidence Contract v1

`pdr.cec/1.0`, JSON Schema subset validated by `eef/core/schema.py` (no new dependency). Core
sections: experiment (id, kind, authorization, collection mode, classification, window),
provider and region, application (version, commit, upstream tag and commit), configuration,
dataset (generator, seed, volume), resources (17 neutral categories, 8 layers, phases planned /
defined in IaC / provisioned / after cleanup, effective configuration), relations (with
evidence), lifecycle (13 checkpoints, events), tests, metrics, security (identities, findings,
controls), failures and recovery, costs, cleanup, provenance, limitations, `platform.<cloud>`,
`extensions.<name>`.

Rules (`eef/contracts/conventions.md`): 11 statuses (observed, estimated, hypothesis, simulated,
validated offline, validated authenticated, pending, not collected, not applicable, failed,
partial); a missing value is `null` with a status, **never zero**; UTC `Z` timestamps; closed
unit list; extrapolations are hypotheses; test outcomes are never reclassified; billed costs
stay pending until reconciled. Versioning and evolution: `eef/contracts/compatibility.md`.

## 3. Checkpoints

preflight, lease acquisition, provisioning, post-provision inventory, effective configuration,
execution start, execution and metric sampling, functional tests, failure and recovery tests,
evidence export before cleanup, cleanup, independent post-cleanup audit, financial
reconciliation. Each record: status, start, end, duration, source, errors, limitations, attempts.

`eef/core/checkpoints.py`: each collector has a timeout (worker thread, abandoned on overrun),
bounded attempts and bounded backoff; before every attempt the runner checks the deadline minus a
**cleanup reserve** and stops collecting when the reserve would be used (`not_collected` with the
reason). `run_cleanup()` always runs cleanup, after an export attempt that cannot delay it; a
cleanup failure is recorded. A checkpoint with failed collectors is `partial`, never complete.

## 4. GCP collectors (offline adapters)

`eef/providers/gcp/catalog.py` (data) and `collectors.py` (normalizers). Live mode raises
`LiveCollectionNotAuthorized`; no module imports a Google client or a network library (tested).
Costs: [P] pending verification against the official price page before any live use, [E]
estimate at list price; no free tier or credit assumed.

| collector | API / source | minimum permissions | moment (checkpoints) | possible cost | sensitivity | future authorization |
|---|---|---|---|---|---|---|
| Cloud Asset Inventory | cloudasset.googleapis.com v1: assets.searchAllResources, assets.list (resource content) | `cloudasset.assets.searchAllResources`, `cloudasset.assets.listResource` | preflight, post_provision_inventory, post_cleanup_audit | [P] API price not verified; enabling it is a configuration change | high: resource names, project ids, labels; sanitized before persistence | enable cloudasset API on the campaign project and grant the viewer permission to the collector identity (new gate) |
| Resource Manager | cloudresourcemanager.googleapis.com v3: projects.get, projects.getIamPolicy | `resourcemanager.projects.get`, `resourcemanager.projects.getIamPolicy` | preflight, post_provision_inventory, post_cleanup_audit | [P] no charge recorded for these reads; not verified | high: project id and number, member e-mails | already used by the spikes through gcloud with the owner account; a collector identity needs its own grant |
| Cloud SQL Admin + PostgreSQL catalog | sqladmin.googleapis.com v1: instances.get, instances.list, operations.list, flags.list; SQL over the connector: pg_replication_slots, pg_settings | `cloudsql.instances.get`, `cloudsql.instances.list`, cloudsql.instances.connect (catalog reads) | effective_configuration, execution_sampling, failure_recovery_tests, evidence_export_before_cleanup | none beyond the running instance [E]; reads add no per-call charge as far as recorded [P] | high: instance IPs, connection names, user names | covered only inside an authorized Cloud SQL campaign (S-02B / PG-WAL-01 gates) |
| Cloud Storage | storage.googleapis.com JSON v1: buckets.get, buckets.getIamPolicy, objects.list (metadata only) | `storage.buckets.get`, `storage.buckets.getIamPolicy`, `storage.objects.list` | post_provision_inventory, execution_sampling, evidence_export_before_cleanup, post_cleanup_audit | [E] list operations are Class A operations at list price; bounded pages | medium: bucket and object names | campaign gate that creates the buckets |
| Firestore (lease documents) | firestore.googleapis.com v1: projects.databases.get, documents.get on the lease collection | `datastore.databases.get`, `datastore.entities.get` | lease_acquisition, evidence_export_before_cleanup, post_cleanup_audit | [E] one document read per call at list price | low: synthetic lease holders | persistent control plane (bootstrap gate) |
| Cloud Run jobs | run.googleapis.com v2: jobs.get, executions.list, executions.get | `run.jobs.get`, `run.executions.list`, `run.executions.get` | effective_configuration, execution_start, execution_sampling, functional_tests | [P] reads not charged as far as recorded; not verified | medium: service account e-mails, image digests | campaign gate (C1) |
| Workflows | workflowexecutions.googleapis.com v1: executions.list, executions.get | `workflows.executions.list`, `workflows.executions.get` | execution_start, execution_sampling, functional_tests | [P] reads not charged as far as recorded; not verified | medium: arguments may include identifiers | campaign gate (C1) |
| Artifact Registry | artifactregistry.googleapis.com v1: repositories.get, dockerImages.list | `artifactregistry.repositories.get`, `artifactregistry.dockerimages.list` | preflight, effective_configuration | [P] reads not charged as far as recorded; storage billed separately | medium: registry host and project id in URIs | bootstrap gate (registry in the control plane) and image publication gate |
| Compute Engine | compute.googleapis.com v1: instances.get, disks.list, firewalls.list | `compute.instances.get`, `compute.disks.list`, `compute.firewalls.list` | post_provision_inventory, effective_configuration, post_cleanup_audit | [P] reads not charged as far as recorded | high: IPs and network names | campaign gate that creates VMs |
| Cloud Monitoring | monitoring.googleapis.com v3: projects.timeSeries.list | `monitoring.timeSeries.list` | execution_sampling, evidence_export_before_cleanup | [P] API read calls may be charged beyond a quota; not verified | medium: resource labels | enable monitoring API on the campaign project (not authorized in A-11/A-14) |
| Cloud Logging / Audit Logs | logging.googleapis.com v2: entries.list (cloudaudit.googleapis.com/activity; data_access only if enabled) | `logging.logEntries.list`, logging.privateLogEntries.list (data access logs only) | post_provision_inventory, evidence_export_before_cleanup, post_cleanup_audit | [P] reads and retention prices not verified | high: principal e-mails, caller IPs | enable logging API reads on the campaign project (not authorized in A-11/A-14) |
| IAM and service accounts | iam.googleapis.com v1: projects.serviceAccounts.list, serviceAccounts.keys.list (USER_MANAGED); project policy via resource_manager | `iam.serviceAccounts.list`, `iam.serviceAccountKeys.list` | preflight, post_provision_inventory, post_cleanup_audit | [P] reads not charged as far as recorded | high: service account e-mails | already used by spikes through gcloud with the owner account |
| Billing (manual report or CSV import) | none: the owner reads the Cloud Billing reports page or downloads its CSV; eef.core.finance.import_billing_csv imports it | none for the collector; the owner uses their own billing viewer access | financial_reconciliation | none | high: billing account id; sanitized | none for manual import; an export or API would be a new gate |
| Terraform plan/state (local, offline) | none: `terraform show -json` of a saved plan or state file | none (local files) | preflight, effective_configuration | none | high (state); low after reduction | plan/apply against GCP need their gates; offline `terraform show` needs none |
| GitHub Actions | GitHub REST: GET /repos/{owner}/{repo}/actions/runs, /runs/{id}/jobs (or gh run view --json) | actions:read on the repository | preflight, functional_tests | none to GCP | low | read-only gh use already allowed for checks |
| Application and spike test results (local) | none: unittest output, spike cases JSON (cases.json), equivalence reports | none (local files) | functional_tests, failure_recovery_tests | none | low after sanitization | none |
| Security scanners and SBOMs (local) | none: Trivy/Grype/Checkov JSON and SPDX/CycloneDX SBOMs produced by tools/images and tools/checks | none (local files) | preflight, effective_configuration | none | low | none |

Data format, limitations and error behaviour:

| collector | format | limitations | error behaviour |
|---|---|---|---|
| Cloud Asset Inventory | JSON (asset type, name, location, labels, state) | API must be enabled on the project; index lag means a just-created or just-deleted resource may be missing or stale; after project deletion the project cannot be searched | timeout and bounded retries from eef.core.checkpoints; on failure the checkpoint is recorded failed/partial with the error; never blocks cleanup |
| Resource Manager | JSON (lifecycle state, labels, IAM bindings) | DELETE_REQUESTED is not final deletion; no organization (Q-03), so no folder or org policy evidence | timeout and bounded retries from eef.core.checkpoints; on failure the checkpoint is recorded failed/partial with the error; never blocks cleanup |
| Cloud SQL Admin + PostgreSQL catalog | JSON (settings, state, operations); SQL rows | catalog reads need a database role and a reachable instance; nothing after deletion; operations list is bounded | timeout and bounded retries from eef.core.checkpoints; on failure the checkpoint is recorded failed/partial with the error; never blocks cleanup |
| Cloud Storage | JSON (bucket settings, object names, sizes, generations) | object listing of large prefixes is paged and bounded; content is never read | timeout and bounded retries from eef.core.checkpoints; on failure the checkpoint is recorded failed/partial with the error; never blocks cleanup |
| Firestore (lease documents) | JSON (lease document fields, update times) | reads one known document; does not list collections | timeout and bounded retries from eef.core.checkpoints; on failure the checkpoint is recorded failed/partial with the error; never blocks cleanup |
| Cloud Run jobs | JSON (job template, executions with start/completion times, task counts) | execution history retention is limited; resource usage needs Monitoring | timeout and bounded retries from eef.core.checkpoints; on failure the checkpoint is recorded failed/partial with the error; never blocks cleanup |
| Workflows | JSON (state, start/end, error, step results) | arguments and results may hold data: only state and times are kept | timeout and bounded retries from eef.core.checkpoints; on failure the checkpoint is recorded failed/partial with the error; never blocks cleanup |
| Artifact Registry | JSON (image URIs, digests, tags, upload times) | vulnerability data comes from the scanners collector, not from here | timeout and bounded retries from eef.core.checkpoints; on failure the checkpoint is recorded failed/partial with the error; never blocks cleanup |
| Compute Engine | JSON (machine type, disks, network interfaces, firewall rules) | only if a campaign uses VMs (the control VM option of doc 22) | timeout and bounded retries from eef.core.checkpoints; on failure the checkpoint is recorded failed/partial with the error; never blocks cleanup |
| Cloud Monitoring | JSON time series (metric type, resource labels, points with interval and value) | metrics are sampled (often 60 s) and delayed by minutes; reading after cleanup still works for the project only until deletion; S-02 has no Monitoring evidence because the API was not enabled | timeout and bounded retries from eef.core.checkpoints; on failure the checkpoint is recorded failed/partial with the error; never blocks cleanup |
| Cloud Logging / Audit Logs | JSON log entries (method, principal, status, resource, time) | Admin Activity logs are on by default; Data Access logs are not; principals are e-mails and must be sanitized; S-02 has no audit evidence | timeout and bounded retries from eef.core.checkpoints; on failure the checkpoint is recorded failed/partial with the error; never blocks cleanup |
| IAM and service accounts | JSON (accounts, key types, bindings) | lists keys to prove there are none; never creates or reads key material | timeout and bounded retries from eef.core.checkpoints; on failure the checkpoint is recorded failed/partial with the error; never blocks cleanup |
| Billing (manual report or CSV import) | CSV or a recorded reading (service, gross, credits, discounts, net, currency, period) | billing data is delayed (readings after 72 h and after the period closes); no BigQuery export, no API (not authorized) | timeout and bounded retries from eef.core.checkpoints; on failure the checkpoint is recorded failed/partial with the error; never blocks cleanup |
| Terraform plan/state (local, offline) | JSON (resource addresses, types, planned values) | only resource addresses, types and non-sensitive attributes are kept; state may hold secrets and is never stored; no plan against GCP without its gate | timeout and bounded retries from eef.core.checkpoints; on failure the checkpoint is recorded failed/partial with the error; never blocks cleanup |
| GitHub Actions | JSON (workflow, head SHA, conclusion, job durations) | log contents are not collected (they may hold tokens); run retention is limited | timeout and bounded retries from eef.core.checkpoints; on failure the checkpoint is recorded failed/partial with the error; never blocks cleanup |
| Application and spike test results (local) | JSON | outcomes are copied as recorded; never reclassified | timeout and bounded retries from eef.core.checkpoints; on failure the checkpoint is recorded failed/partial with the error; never blocks cleanup |
| Security scanners and SBOMs (local) | JSON | findings depend on the scanner database date; exceptions are never added by the collector | timeout and bounded retries from eef.core.checkpoints; on failure the checkpoint is recorded failed/partial with the error; never blocks cleanup |

## 5. Metrics

Each metric keeps unit, status, source, interval, aggregation, samples and context
(`$defs/metric`). Names: CPU, memory, storage, I/O, network, job durations, throughput,
latency, error rates, retries, records, FHIR resources published, CDC changes, slots, retained
WAL and its growth, recovery, provisioning and cleanup times. A metric that does not exist is
`not_collected` and gets no chart.

S-02: the **4.05 GiB/h** retained-WAL growth is stored as observed for the C10 write loop on that
instance only, with that context; the disk-fill time is a hypothesis (`extrapolation: true`).
PG-WAL-01 is prepared, not implemented: its measurements fit `wal.retained` (samples),
`wal.retained_growth` (rate) and `slot.*` metrics with the workload described in `context`.

## 6. Finance

`eef/core/finance.py` maps the ledger and manual billing CSVs: authorized envelope, estimate,
provisional observation (a reading, never a definitive cost), billed gross, credits, discounts,
net, residual; original currency, exchange rate with pair, source, date and level; period and
service; reconciliation status and next reading. G-08, S-01 and S-02 stay **pending**; the
provisional R$ 0,00 reading of 2026-12-12 is a provisional observation; no financial limit
changed. No billing export, BigQuery or API.

## 7. Security and sanitization

`eef/core/sanitize.py` reuses the repository's approach (stable placeholders, credential-guard
fragments of 12+ characters) with neutral rules (PEM, JWT, GitHub tokens, bearer values, URL
credentials, e-mails, IPv4, local user paths) and provider packs (`eef/providers/gcp/patterns.py`,
copied from `tools/security/patterns.py`, alignment tested; plus resource UUIDs). Export-format
checks: script, event handlers, `javascript:`, frames and `foreignObject`, external references
and `@import` in HTML/SVG; external images and raw HTML handlers in Markdown; spreadsheet
formula cells in CSV (writer neutralizes them); PNG text/EXIF/ICC/time chunks; PDF JavaScript,
actions, links, embedded files and author metadata; gzip timestamp and file-name headers; tar path
traversal, links, devices and owner metadata, recursively (depth-bounded). Reports refuse to
publish when any output has a finding. Synthetic credentials only; no incident identifier is
repeated.

**A-15 hardening** (adversarial tests in `tests/test_eef_security.py`, synthetic values built at
runtime):

- *New neutral rules.* IPv6 (RFC 3849 documentation range, loopback and unspecified pass),
  AWS access key ids and secret keys, Azure storage/Service Bus keys, SAS signatures and client
  secrets, and generic `password|secret|api_key|token = value` assignments (placeholders and code
  calls pass).
- *Split and encoded values.* Tokens split by whitespace, quotes, `+` or line continuations, and
  registered secrets split into pieces shorter than 12 characters. Base64/base64url,
  URL-encoded and HTML-entity-encoded values are decoded and checked; `text()` replaces an
  encoded span as a whole.
- *Archives.* Zip is supported (traversal, drive letters, links, encrypted members, comments).
  Limits: nesting depth 4, 64 MiB per file or member, 256 MiB decompressed per artifact, 10,000
  members. Gzip is decompressed with a bounded output (bomb guard).
- *Filesystem.* `scan_path` never follows symbolic links; links and special files are findings.
- *Active content.* Checked again after entity decoding. Added: `vbscript:`, `data:` URLs in
  links and frames, `srcdoc`, `<base>`, `<form>`, link-attribute animation, SVG `<metadata>`,
  RDF and editor namespaces, and Markdown frames. CSV formula characters after leading spaces,
  and `|`, are flagged and neutralized. JPEG EXIF, XMP and comments; PDF `/AA`.
- *Fail safe.* An unknown binary, an unreadable or over-limit archive or a scanner exception
  is a finding ("sanitization not proven"). `manifest.verify` rejects every entry whose status
  is not `clean`.
- *Known limit.* An identifier that no rule knows (a real resource name) is caught only when the
  caller registers it with `add_secret()`. The review found such identifiers in published
  evidence (doc 31, INC-2026-12-13-01 and -02).

## 8. Manifest

`MANIFEST.json` (`pdr.eef-manifest/1.0`) next to every report: schema version, generator and
version, source commit, `generated_at` (the only nondeterministic field; `SOURCE_DATE_EPOCH`
fixes it), entries with SHA-256, size, role (original/derived), `derived_from`, transformation
and sanitization status, limitations and a content digest. **Integrity is not authenticity.**

## 9. Reports, charts and diagrams

`eef/core/report.py`: self-contained HTML (inline CSS, CSP meta, no script, no external
reference), Markdown, JSON (`cec.json`), CSV (checkpoints, tests, metrics, costs, resources), SVG
charts and diagrams. Sections: executive summary, configuration, inventory, timeline, performance,
functional validation, security, failure and recovery, cost, cleanup, limitations, manifest.
Unavailable values print as "unavailable (status; reason)". PNG and PDF are not produced in v1:
no deterministic rasterizer without a new dependency (ADR 0015).

Charts (`eef/core/charts.py`): campaign timeline, step durations, metric time series (CPU,
memory, storage/WAL, throughput when present), summary bars (latency, recovery times), test
outcomes, cost evidence by kind, inventory before/after. Each carries title, unit, source,
period, context and limitations. Missing values are dashed placeholders, never zero bars.
Cost by campaign, vulnerability evolution and data equivalence templates use the same bar and
line primitives once such data exists in a document.

Diagrams (`eef/core/diagram.py`): provider boundary, region, persistent control plane, temporary
campaign environment (identity and security, orchestration, processing, persistence,
observability), operational lifecycle; variants planned, defined in IaC, provisioned, after
cleanup. Only resources and relations present in the evidence are drawn; a variant without
evidence is not drawn and the report says so. Provider style packs supply colours and icon slots;
official icons are not embedded (licence not reviewed).

## 10. Optional extension: AI-assisted engineering

`extensions.engineering_process` (`eef/core/devprocess.py`): commits and agent co-authored
commits from `git log`, changed lines as context, decision/authorization/intervention counts only
from a human-written record; human, agent and test time `not_collected` unless recorded. No
transcript, prompt, credential or memory is read. Commits, lines and tokens are not productivity
measures; a co-author trailer is not a share of work.

## 11. Retrospective reports

`python3 tools/eef/eef.py retro all` writes `docs/evidence/eef/retro/{g08,s01,s02}/`. Originals
are read, never modified (tested by digest). Each document lists its sources with SHA-256
(original, or derived for doc 28 §9.1 / doc 33 §8.7 points absent from the files).

- **G-08**: concurrency, lease and Firestore/GCS fencing cases (35 + 2 smoke), conditional-write
  latencies (p50/p95/max), audit summary, cleanup verified; costs pending.
- **S-01**: main run and supplement listed separately (no consolidation), token expiry probes,
  catalog and multipart findings, HTTP-log credential finding; costs pending.
- **S-02**: 7 passed, 3 observed, **C03 failed**, **C12 and C13 not measured** (raw statuses kept
  in findings; C13b folded into C13); C10 WAL samples; Monitoring metrics and audit events
  **not collected**; costs pending.

## 12. Multicloud transfer package

`python3 tools/eef/package.py` builds `dist/eef/eef-kit-1.0.0.tar` (uncompressed,
deterministic). It holds contracts, core, templates, synthetic fixtures (including the minimal
AWS and Azure documents and example styles), conformance, the provider template, `eef/LICENSE`
(MIT) and `eef/GOVERNANCE.md`. `dist/eef/KIT-MANIFEST.json` (committed) lists every file and the
tar digest (A-15 value in the release notes and the A-15 report; it supersedes the unpublished
A-14 digest). The GCP provider is not in the kit. Python 3.12+ (tested on 3.12, 3.13 and 3.14),
standard library only.

- Adoption procedure: `eef/providers/_template/ADOPTION.md`.
- Acceptance: `eef/conformance/acceptance.md`.
- Versions, compatibility, `eef.lock`, divergence detection and fix propagation:
  `eef/GOVERNANCE.md`. Conformance K9 enforces that vendored shared files are unmodified.
- Official distribution: release `eef-kit-v1.0.0` (A-16.1; ADR 0015 Accepted). Handoff to the AWS
  and Azure projects, including reconciliation with the AWS EEF work in progress: doc 35.

**A-15 isolated validation.** The tar was built twice (identical bytes), checked with
`sha256sum -c` and inspected (66 members, all regular, 0644, owner 0/0, no absolute or `..`
paths). It was extracted with the `data` filter into a scratch directory. Two runs followed:
`env -i` with an empty HOME and `python3 -I` on the host, and `python:3.13-slim` with
`--network none` and only the kit mounted read-only. Both ran K1–K9 on the four synthetic
documents and rendered their reports. The kit and the rendered reports scanned clean.

## 13. CI: images check on every pull request

The `images` workflow now runs on every pull request and ends successfully without building
when no image input changed, so the check is always conclusive (it was absent on docs-only pull
requests because of the `paths` filter). The build itself still runs only for image inputs or by
hand.

A-15: the decision is made by `tools/workflows/image_inputs.py` (unit-tested), taken from the
pull request's **base** commit when present, so a pull request cannot weaken its own judge.
- *Inputs:* `runtime/images/`, `runtime/pdr_step/`, `runtime/bin/`, `tools/images/` (build,
  scanners pinned by digest, gate policy), `tools/requirements/`, `upstream.lock`, everything
  under `.github/`, and the classifier itself.
- *Renames:* listed as two paths, so moving a file out of an input looks like what it is.
- *Fail safe:* no merge commit, a git error or an empty list means build. A docs change mixed
  with any input builds.
- *Residual risk:* a pull request can edit the workflow YAML itself. That change is an input
  (it builds) and is visible in review, and the job has read-only permissions and no secrets.

**Recommended ruleset configuration (for the owner to apply manually; not changed by A-14):**
on the active `protect-main` ruleset, keep the required checks `python`, `terraform` and
`checkov` (strict) and **add `images`** (job of the images workflow); keep pull request required,
threads resolved, deletion and non-fast-forward blocked, no bypass actors. With the workflow
change, requiring `images` no longer blocks docs-only pull requests. Apply only after this PR's
`images` run is seen reporting on a pull request.

## 14. Limitations

- Offline only: no collector has run against GCP; permissions and costs are documented, not
  tested ([P] items need checking before any live use).
- Retrospective reports are only as complete as the preserved evidence; gaps are explicit.
- No PNG/PDF; no official icons embedded.
- The JSON Schema validator supports a subset (unsupported keywords are refused, not ignored).
- Sanitization is pattern-based: a real resource name that matches no rule must be registered as
  a secret by the caller.
- Thread-isolated collectors that overrun are abandoned, not killed (Python cannot stop a
  thread); collectors must be read-only, or use `isolation="process"` (fork; POSIX).
- Kit compatibility below Python 3.12 is not tested.

## 15. Requirements before authenticated validation (EEF is a prerequisite, gates unchanged)

1. Owner approval of ADR 0015 and of this PR.
2. A named gate per campaign (S-02B, PG-WAL-01, S-03, C1, bootstrap, WIF stay blocked as before).
3. For each collector used live: the API enablement and read-only grant listed above, approved
   in that gate, with its [P] cost checked.
4. Collector identity without keys; least privilege; collection inside the window with the
   cleanup reserve; reports generated and scanned before publication.
5. Billing readings stay manual until an export is separately approved.
