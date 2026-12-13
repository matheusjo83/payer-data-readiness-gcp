# Contract versioning, compatibility and evolution

The contract id is `pdr.cec/MAJOR.MINOR`; the document's `schema` field carries it. Platform
extensions have their own ids (`pdr.cec.platform.gcp/1.0`).

## Rules

| change | version | readers |
|---|---|---|
| new optional field, new enum value in an *open* list (`extensions`, `platform.*` contents) | MINOR | old readers ignore it |
| new value in a closed enum (status, unit, category, checkpoint, cost kind) | MINOR, announced in CHANGELOG | old validators reject documents using it: upgrade validator first |
| new required field, removed field, renamed field, changed meaning or unit | MAJOR | not compatible |
| tighter pattern or range | MAJOR | may reject old documents |
| editorial (descriptions, docs, examples) | none | — |

- A validator for `1.x` validates every `1.y` with `y <= x`. Documents keep the version they were
  written with; they are never rewritten in place. A migration writes a new derived document
  that references the old one in `provenance`.
- The core is closed (`additionalProperties: false`): new provider concepts go to
  `platform.<cloud>` first. A concept enters the core only when at least two providers need it,
  with a neutral name, by a MINOR version agreed by the owner.
- Status vocabulary and the "missing is never zero" rule are frozen for v1.
- Each provider repository owns its `platform.<cloud>` schema. This repository only holds a
  placeholder for AWS and Azure (`contracts/platform/*-v0.1.schema.json`).
- The conformance suite (`eef/conformance/`) is versioned with the contract: kit `1.0.x` runs
  the `1.0` cases. A provider claims conformance by running it unchanged on its own documents.

## Changelog

- `1.0` (A-14, 2026-12): first version. 11 statuses, 13 checkpoints, 17 resource categories,
  8 cost kinds, `platform.{gcp,aws,azure,local}`, `extensions`.
