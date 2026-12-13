# Common Evidence Contract v1: conventions

Contract id `pdr.cec/1.0` (`cec-v1.schema.json`). Provider-neutral: GCP, AWS and Azure
implementations write the same core document; anything specific to a cloud goes under
`platform.<cloud>` and anything experimental under `extensions.<name>`. Decided in ADR 0015.

## Value objects

Every measured, estimated or configured quantity is a value object:

```json
{"value": 4.05, "status": "observed", "unit": "GiB/h", "source": "instance describe, 2 readings", "note": "...", "evidence": "path"}
```

`value` and `status` are required. `value` may be a number, string, boolean or `null`.

| status | meaning | value |
|---|---|---|
| `observed` | read directly from a system during the experiment | required |
| `estimated` | computed from list prices, models or other observations | required |
| `hypothesis` | an untested assumption or an extrapolation | optional |
| `simulated` | produced by a fake, fixture or offline harness | required |
| `validated_offline` | checked by an offline test or rehearsal | required |
| `validated_authenticated` | checked against the real cloud with credentials | required |
| `pending` | expected later (for example billing delay) | must be `null` |
| `not_collected` | could have been collected and was not | must be `null` |
| `not_applicable` | does not apply to this experiment | must be `null` |
| `failed` | collection or check ran and failed | optional |
| `partial` | collected or validated only in part | optional |

**A missing value is `null` with a status saying why. It is never `0`.** A zero is a measurement
and needs an `observed`/`validated_*` status; a billed zero needs explicit `evidence`.

## Timestamps, durations, units, precision

- Timestamps: UTC, ISO 8601 with `Z`, optional fraction up to microseconds
  (`2026-12-12T19:20:01Z`). Offsets other than `Z` are invalid.
- Durations: a value object with unit `s`, `ms`, `min` or `h`.
- Units come from the closed `unit` enum of the schema (SI and binary prefixes: `GiB` is 2^30
  bytes, `GB` is not used). Rates use `/` (`GiB/h`, `count/s`). Currency codes are ISO 4217.
- Precision: store what the source gave; do not round on ingestion. Reports format numbers
  (four significant digits below 1000) and never write the rounded value back.
- A metric sample `t` is seconds since `experiment.window.start` (number) or a timestamp.

## Names

- Field names: `snake_case`. Metric names: dotted lowercase (`wal.retained`, `cpu.utilization`),
  pattern `^[a-z][a-z0-9_]*(\.[a-z0-9_]+)*$`.
- Experiment ids: letters, digits, `.`, `_` and `-`, up to 64 characters; this project uses uppercase (`S-02`, `G-08`).
- Resource `category` is one of 17 neutral categories (`database`, `object_store`,
  `document_store`, `container_service`, `batch_job`, `workflow`, `container_registry`, ...);
  `native_type` carries the provider's own type name (`sqladmin.Instance`, `AWS::RDS::DBInstance`).
- Placeholders after sanitization look like `<kind-n>` (`<email-1>`, `<project-1>`).

## Evidence levels in documents

- `experiment.collection_mode`: `live` (collected by the framework during the run),
  `retrospective` (rebuilt later from preserved evidence; `limitations` must say so) or
  `simulated` (fixtures).
- Outcomes and statuses of tests are independent: a `failed` test stays `failed`; a case that
  was not measured is `not_measured` with `not_collected`/`partial`/`pending`. Derivation never
  reclassifies a test.
- An extrapolation (`metrics[].extrapolation: true`) must be `hypothesis`.
- Costs: `authorized_envelope` is an authorization, not spending; `estimate` is `estimated` or
  `hypothesis`; a `provisional_observation` is never validated; `billed_gross`, `credits`,
  `discounts`, `net` exist as figures only after reconciliation, otherwise they are `pending`.
  Exchange rates carry rate, pair, source, date and status.

## Provenance

`provenance.sources` lists every original file with its SHA-256 and role. `transformations` lists
what was done, in order. Reports also carry a `MANIFEST.json` (eef/core/manifest.py) with each
output file's SHA-256, role (`original`/`derived`), `derived_from` and sanitization status.
A digest proves integrity, not authenticity.
