# ADR 0015: Experimental Evidence Framework (EEF) and the Common Evidence Contract

Status: **Accepted** (A-16/A-16.1, 2026-12-13). The owner approved the architectural direction
and the multicloud governance after the A-15 review (PR #4, squash `622cbbc`). Accepted are:

- a provider-independent Common Evidence Contract (`pdr.cec/1.0`);
- a versioned shared distribution: transfer kit `1.0.0`, published as its own release line
  `eef-kit-v<version>`, separate from the application releases `v0.x`;
- separation between the core (standard library only, never imports a provider) and the
  provider adapters (`eef/providers/<cloud>`, `platform.<cloud>`);
- version governance (`eef/GOVERNANCE.md`: contract, kit, adapter and application versions);
- conformance tests K1–K9 that every adopter runs in CI;
- the adopter's `eef.lock` (tar digest, manifest digest, source tag and commit, adapter);
- no silent divergence: K9 fails on edited or added shared files, and fixes reach adopters only
  through a new kit version;
- GCP as the first reference implementation, not a universal architecture.

History: proposed in A-14 (PR #3, `3db0f9a`); reviewed and stabilized in A-15 (PR #4,
`622cbbc`). Acceptance followed the A-16.1 incident assessment (doc 31). Offline only: no GCP,
AWS or Azure call, API, resource or permission.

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
   provider's own visual standard and icons. A conformance suite (checks K1–K9,
   `eef/conformance/`) and an adoption guide (`eef/providers/_template/ADOPTION.md`) define how
   another provider proves it follows the contract. This repository does not change the AWS or
   Azure repositories and the premise widens neither the operational nor the financial scope.

10. **A-15 review and stabilization.**
    - *Neutral shared parts.* Core, templates and conformance carry no GCP name, path or
      currency assumption: ledger source and currency are parameters, the cost chart uses the
      entries' own currency and shows other currencies unconverted, and source-repository
      references are generic. Minimal synthetic AWS (us-east-1, USD) and Azure (eastus, EUR)
      documents, with example styles (not official branding), validate and render with the same
      core and no provider code.
    - *Four versions* (`eef/GOVERNANCE.md`, shipped in the kit): contract `pdr.cec/1.0`, kit
      `1.0.0`, adapter (`ADAPTER_VERSION`, `eef.providers.gcp 1.0.0`) and application (`v0.x`).
      It defines MAJOR/MINOR/PATCH criteria, compatibility, migration, an adopter `eef.lock`,
      origin records and fix propagation. Conformance check **K9** fails when a shared file
      differs from `KIT-MANIFEST.json`, when a file is added to a shared part, or when the lock
      does not match. A provider cannot evolve the core silently.
    - *Kit 1.0.0* (never published, so the version stays and the A-14 digest is superseded) now
      also carries `eef/LICENSE` (MIT) and `eef/GOVERNANCE.md`. It runs on Python 3.12, 3.13
      and 3.14 with the standard library only. An f-string that needed 3.12 parsing was
      rewritten.
    - *Sanitization hardening.* Added IPv6 (RFC 3849 and loopback pass), neutral AWS/Azure
      credential shapes, generic secret assignments, split tokens and registered secrets, and
      base64, URL and entity encodings. Also: zip archives, size, member and depth limits,
      symbolic links and special files, entity-encoded active content, SVG metadata, CSV
      formulas after spaces, and JPEG metadata. Anything the scanner cannot verify is a finding,
      and a manifest entry that is not `clean` fails verification (fail safe). Identifiers no
      rule knows must be registered by the caller; this limit is documented.
    - *Cleanup protection.* Each collector attempt gets a private deep copy of the context. An
      overrunning thread is abandoned, its result discarded and recorded as a limitation; an
      optional process isolation terminates it. Offline tests prove that a hung collector
      cannot delay cleanup, that attempts and the reserve are bounded, that no collection starts
      after the limit, and that partial or failed collection is never recorded as complete. The
      lifecycle cleanup mechanisms are unchanged.
    - *Retrospectives.* Five severities that the original evidence never assigned are now
      `unknown`, with a limitation. A minute-precision event keeps its fill but says so. Tests
      cross-check values, units and precision against the originals and require that every
      chart and table is traceable.
    - *CI.* The images classifier moved to `tools/workflows/image_inputs.py`, taken from the
      base commit. It lists renames as two paths and treats `.github/`, `tools/requirements/` and
      itself as inputs. It fails safe (build) on any doubt.
    - *Incidents* INC-2026-12-13-01 (resource identifiers in evidence) and -02 (a caller IP in
      G-08 evidence) are registered in doc 31 without repeating values and without rewriting
      history.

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
