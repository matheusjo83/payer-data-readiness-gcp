# ADR 0015: Experimental Evidence Framework (EEF) and the Common Evidence Contract

Status: **proposed** (A-14, 2026-12-13). The owner set the direction in A-14 and its mandatory
multicloud complement; the design choices below await the owner's review in the EEF pull
request. Offline only: no GCP call, API, resource or permission.

## Context

The campaigns (G-08, S-01, S-02) produced evidence in per-spike shapes: timelines, case files,
inventories, journals and ledger entries. Articles, architecture documentation and multicloud
portability studies need the same facts in one comparable form. That form must keep the level of
every value (observed, estimated, pending, …), never invent missing data, and be safe to publish.

The AWS and Azure projects will adopt the same contract later. GCP is the first reference
implementation of a common contract, **not** the definition of a universal architecture. No
provider ranking is intended.

## Decision

1. **Five separated parts** in `eef/`, so that everything except a provider adapter can move to
   another repository unchanged:

   | Part | Path | Depends on |
   |---|---|---|
   | Contracts | `eef/contracts/` (JSON Schema, conventions, compatibility rules, field dictionary) | nothing |
   | Core | `eef/core/` (validation, status vocabulary, checkpoints, sanitization, manifest, finance, reports, charts, diagrams, development-process extension) | Python standard library only |
   | Templates | `eef/templates/` (report stylesheet, visual standard, diagram editorial layout) | nothing |
   | Fixtures | `eef/fixtures/` (synthetic, sanitized conformance documents; provider fixtures) | nothing |
   | Providers | `eef/providers/<cloud>/` (adapters, native patterns, diagram style, retrospective builders) | Core |

   A conformance suite (`eef/conformance/`) runs against any provider's documents. Core never
   imports a provider. The core sanitizer has only provider-neutral rules; providers add pattern
   packs.

2. **Common Evidence Contract v1** (`pdr.cec/1.0`):
   - a provider-neutral core with closed objects (unknown core fields are invalid);
   - open extension points `platform.gcp`, `platform.aws`, `platform.azure` and `extensions.*`;
   - neutral resource categories (database, object store, …), with the native type kept as data;
   - every measured or claimed quantity is a *value object* with a status from an 11-term
     vocabulary: observed, estimated, hypothesis, simulated, validated_offline,
     validated_authenticated, pending, not_collected, not_applicable, failed, partial;
   - a missing value is `null` with a non-observed status: **never zero**.
   - Semver: a minor version only adds optional fields; a major version is needed for anything
     else.

3. **No new dependency.** A small JSON Schema validator for the subset the contract uses lives in
   core, so the kit runs on a plain Python 3.11+ in any repository and in CI.

4. **Lifecycle checkpoints** (13, from preflight to the later financial reconciliation):
   - each has a status, times, duration, source, errors and limitations;
   - collectors run with a timeout, a bounded number of attempts and a deadline reserve;
   - collection never blocks or delays cleanup, and a collector failure is recorded as such.

5. **Reports** are generated offline from contract documents: self-contained HTML (inline CSS
   and SVG, no script, no external reference), Markdown, JSON, CSV (formula-injection safe) and
   SVG charts and diagrams.
   - **PNG and PDF are not produced in v1.** There is no deterministic local rasterizer without
     adding a dependency; that would need the owner's approval.
   - Diagrams draw only resources and relations present in the evidence.
   - Diagrams share one editorial structure across providers: provider boundary, region,
     persistent control plane, temporary campaign environment, identity and security,
     orchestration, processing, persistence, observability, lifecycle.
   - Each provider supplies its own visual style. Official provider icons are **not bundled**:
     licences differ per provider and redistribution in this repository has not been reviewed.
     The style pack names the icon slots so an approved icon set can be added later.

6. **Integrity, not authenticity.** A manifest lists every artifact with SHA-256, role (original
   or derived), what it was derived from, the transformation and the sanitization status.
   - A hash proves the file is unchanged. It does not prove the measurement is true.
   - Generation is deterministic; the only exceptions (generation time) are listed in the
     manifest and excluded from its content digest.

7. **Retrospective reports** for G-08, S-01 and S-02 are built from the preserved evidence and
   marked `collection_mode: retrospective`. Originals are never modified; derived artifacts go to
   `docs/evidence/eef/retro/`.

8. **Transfer kit.** `tools/eef/package.py` builds a deterministic, versioned archive of
   contracts, core, templates, synthetic fixtures, the conformance suite and a provider template,
   for adoption by the AWS and Azure projects. No new repository is created. The archive is an
   **uncompressed tar** (fixed order, mtime 0, no owner names), so its SHA-256 depends only on the
   file contents and not on the zlib build; `dist/eef/KIT-MANIFEST.json` (committed) records every
   file and the tar digest, and CI rebuilds and compares it. The GCP provider is not in the kit.

9. **Multicloud premise (A-14 complement).** The EEF is designed to be adopted later by
   payer-data-readiness-aws and payer-data-readiness-azure: contract, schemas, directory layout,
   templates, report generators, chart standards, validation criteria, manifests and
   sanitization carry no GCP dependency; diagrams keep one editorial structure and use each
   provider's own visual standard and icons. A conformance suite (checks K1–K8,
   `eef/conformance/`) and an adoption guide (`eef/providers/_template/ADOPTION.md`) define how
   another provider proves it follows the contract. This repository does not change the AWS or
   Azure repositories and the premise widens neither the operational nor the financial scope.

## Consequences

- New campaigns can emit contract documents at each checkpoint. The live GCP collectors need APIs
  and roles that are **not** authorized now (doc 34 matrix).
- The kit duplicates the GCP sensitive patterns inside `providers/gcp`, so the provider stays
  self-contained. A test keeps them aligned with `tools/security/patterns.py`.
- PNG/PDF output and official icon sets are follow-ups that need a dependency or licence review.
- EEF is recorded as a prerequisite of the next authenticated campaigns. Gates are unchanged.

## Alternatives considered

- **`jsonschema` or `pydantic`.** Rejected for v1: it adds a dependency to every adopting
  repository and CI; the contract uses a small schema subset.
- **One schema per provider.** Rejected: it would defeat comparability. Provider detail lives in
  `platform.*`.
- **Generate PNG through matplotlib or cairosvg.** Deferred: it is a new dependency, and
  rasterized fonts make output differ across systems.
