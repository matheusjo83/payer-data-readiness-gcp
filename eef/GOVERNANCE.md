# EEF governance: shared versions, compatibility, origin and propagation

The Experimental Evidence Framework is shared by payer-data-readiness-gcp (source and first
reference implementation), payer-data-readiness-aws and payer-data-readiness-azure. This file
travels inside the transfer kit. It is the rule set every adopter follows; no provider evolves
the common core on its own.

## 1. Four versions, never mixed

| version | example | identifies | where it is recorded | who changes it |
|---|---|---|---|---|
| **Contract** | `pdr.cec/1.0` | the evidence document format (schema + semantic rules) | `schema` field of every document; `$id` of `contracts/cec-v1.schema.json` | owner-approved kit release only |
| **Kit** | `1.0.0` | the shared parts: contracts, core, templates, synthetic fixtures, conformance, provider template, this file | `eef/VERSION`; `KIT-MANIFEST.json`; adopter's `eef.lock` | owner-approved kit release only |
| **Adapter** | `eef.providers.gcp 1.0.0` | one provider's package (`eef/providers/<cloud>/`) and its `platform.<cloud>` schema | `ADAPTER_VERSION` in the package; `provenance.generator` of documents it builds | that provider's repository |
| **Application** | `v0.4.0` | the provider repository's own release (infrastructure, lifecycle, campaigns) | that repository's tags and releases | that provider's repository |

A kit version names exactly one contract version (`KIT-MANIFEST.json` → `contract`). An adapter
declares the kit line it needs (`REQUIRES_KIT`, e.g. `1.0`). An application release states the
kit and adapter versions it used.

## 2. Change classes

**Contract** (`MAJOR.MINOR`; see `contracts/compatibility.md`):
- MINOR: new optional field, new value in an open area (`platform.*`, `extensions.*`), new value in
  a closed enum (status, unit, category, checkpoint, cost kind). Validators upgrade first.
- MAJOR: new required field, removed or renamed field, changed meaning, unit or rule, tighter
  pattern. Needs a migration (§4).
- Frozen for 1.x: the 11 statuses, "a missing value is null, never zero", the 13 checkpoints.

**Kit** (semantic versioning `MAJOR.MINOR.PATCH`):
- PATCH: bug fix or hardening that keeps every valid document valid and every report section in
  place (a sanitizer rule that finds more, a chart layout fix, documentation). Rendered bytes may
  change; validation verdicts on valid documents do not.
- MINOR: new capability, backwards compatible (a new chart, a new optional conformance check, a
  contract MINOR).
- MAJOR: anything that can make a previously conformant provider fail (a contract MAJOR, a new
  mandatory conformance check, a removed API in `eef.core`).
- A published kit version is immutable: same version, same `KIT-MANIFEST.json`, same tar digest.
  Before its first publication a version may still change; its digest is final only when
  published.

**Adapter**: semantic versioning owned by its repository. It must never require edits to shared
files; when it needs a shared change, it asks for a kit release (§6).

## 3. Backwards compatibility

- A kit `X.Y` validates every document of contract versions it lists (`1.0` … `1.Y`).
- Documents are never rewritten in place. They keep the contract version they were written with.
- Rendering a document with a newer PATCH or MINOR kit is allowed. Its manifest records the kit
  version used.
- Conformance results are reported per kit version (`conformance.json` → `kit`).

## 4. Schema migration

1. A contract MAJOR ships with `eef/core/migrate_<from>_<to>.py` (pure function, deterministic)
   and fixtures for both versions.
2. Migration writes a **new derived document**. It names the old one in
   `provenance.sources` (role `original`, with its SHA-256) and the step in `transformations`.
3. Values are never invented during migration. A field the old version did not have becomes
   `null` with status `not_collected` and a note.
4. The original document and its manifest stay unchanged.

## 5. Hash validation and divergence detection

- `KIT-MANIFEST.json` lists every shared file with its SHA-256. The tar digest is published with
  the release (`eef-kit-<version>.tar.sha256`).
- Each adopter commits an **`eef.lock`** next to the vendored kit:

  ```json
  {"kit": "eef", "version": "1.0.0", "contract": "pdr.cec/1.0",
   "tar_sha256": "<published tar digest>", "kit_manifest_sha256": "<sha256 of KIT-MANIFEST.json>",
   "source": {"repository": "matheusjo83/payer-data-readiness-gcp", "tag": "eef-kit-v1.0.0", "commit": "<40 hex>"},
   "adapter": {"name": "eef.providers.<cloud>", "version": "<adapter version>"}}
  ```

- Conformance check **K9** fails when a shared file differs from `KIT-MANIFEST.json`, when a
  file was added to a shared part, or when `KIT-MANIFEST.json` does not match `eef.lock`. Every
  adopter runs the suite in CI. A provider that edits the core goes red; it cannot diverge
  silently.
- **Cross-provider divergence.** Each repository publishes its `eef.lock` and `conformance.json`.
  Two providers have diverged when their locks name different kit versions or digests, or when
  either conformance run fails. The owner compares the locks when planning a comparison across
  clouds. Documents made with different kit MINORs stay comparable; different MAJORs need
  migration first.

## 6. Origin of shared components

- The source of truth for the shared parts is payer-data-readiness-gcp, directory `eef/`, until
  the owner decides otherwise. No separate repository exists at this stage.
- Copied third-party or sibling code keeps a provenance note in its docstring (for example
  `eef/providers/gcp/patterns.py`). The kit carries the MIT licence of the source repository as `eef/LICENSE`.
- The adopter's `eef.lock` records repository, tag and commit, so every vendored file traces to
  one published release.

## 7. Propagation of fixes

1. A defect found in any repository is reported to the source (an issue or the owner's brief),
   with a synthetic reproduction. The adopter does not edit the shared files.
2. The fix lands in the source with tests. The kit version is bumped by §2. The release is tagged
   and published with the tar, its `.sha256` and `KIT-MANIFEST.json`.
3. Each adopter updates in its own pull request. It replaces the vendored parts from the new tar
   (verified digest), updates `eef.lock`, and runs the conformance suite and its own tests.
4. A security fix (sanitizer, format checks) is a PATCH. Adopters apply it before their next
   publication of evidence.
5. Interim workaround while a fix is pending: a provider may add rules in its own pattern pack
   (`providers/<cloud>/patterns.py`) or its own adapter code. It may never patch the core.

## 8. Publication (proposal for the owner)

- Application releases keep their tags (`v0.4.0`, `v0.5.0`, …).
- Kit releases use their own tag line, **`eef-kit-v<version>`** (e.g. `eef-kit-v1.0.0`), on a
  `main` commit whose `dist/eef/KIT-MANIFEST.json` matches. Assets: `eef-kit-<version>.tar`, its
  `.sha256`, `KIT-MANIFEST.json`. The notes state the contract version and the conformance checks.
- An application release note names the kit version its evidence was produced with.
- Merge, tags and releases happen only with the owner's explicit authorization.
