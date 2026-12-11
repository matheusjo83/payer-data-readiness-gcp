# Evidence v0.3.0 (offline)

Status: in progress, 2026-12-11. Level S; no GCP activity.

| Item | File | Result |
|---|---|---|
| 0.3-08 dependency scan | `supply-chain/pip-audit-pyyaml.json` | PyYAML 6.0.3: no known vulnerability (pip-audit 2.10.0) |
| 0.3-08 dependency scan | `supply-chain/pip-audit-checkov.json` | 96 packages; advisories in asteval 1.0.6 (fixed in 1.0.9, blocked by Checkov's pin), ecdsa 0.19.2 and orjson 3.13.0 (no fixed version): SD-02 |
| 0.3-08 reproducible install | `tools/requirements/*.txt`, `lock.sh` | `--require-hashes --no-deps` installs on Python 3.13 (container) and 3.14 (local); `pip check` clean |
| SD-02 probe | `supply-chain/sd02-probe.json` | advisory payloads rejected by Checkov's asteval configuration (probe, not proof; doc 25) |
| Firestore prices | `price-snapshots/firestore_pricing.txt` + `SHA256SUMS` | official page text, location of the default table [H]; prices only the G-08 plan |
| 0.3-03 / A-07 §2.1 C1 local benchmark | `c1-local-benchmark.json` | 3 runs of the C1 path through `pdr-step` and the docker shim, per phase and per step, median and max (local measurement, not a GCP duration) |
| 0.3-02 S-01 bearer probe | `s01-bearer-probe.json` | request shapes DuckDB 1.5.6/DuckLake send with a GCS bearer token, against a local XML-API stand-in (simulation; not real GCS) |
| 0.3-04 S-02 slot drill | `s02-slot-drill.json` | non-superuser create/peek/advance/drop pass; WAL switch and checkpoint need delegation; A-07 extension: allowlist refusal, slot lost past a 48 MB cap and reads refused, non-superuser recovery, restart keeps the slot, revoked delegation denied (level L) |
| 0.3-06 images, SBOM, scan | `images/images-summary.json`, `images/sbom/*.spdx.json.gz` | 4 images built locally (`pdrgcp/*`, never pushed) + 3 bases/upstream images scanned; Syft v1.57.2 (SPDX, no network), Grype v0.122.1 (DB built 2026-12-11T06:24Z), both by digest; maintainers' e-mails redacted in the published SBOMs. Measured locally, see the table below |

### 0.3-06 images (measured 2026-12-11; Grype counts by severity, "fixable" = a fixed version exists)

| Image | Origin | Packages | Critical | High | Medium | Fixable (all) | Before → after (derived only) |
|---|---|---:|---:|---:|---:|---:|---|
| `python:3.12-slim@5b5fe805…` | upstream base (lock) | 96 | 0 | 89 | 90 | 78 | — |
| `postgres:16@ce811508…` | upstream base (upstream pin) | 150 | 4 | 157 | 142 | 141 | — |
| `hapiproject/hapi:v8.12.0-2@0ff86aac…` | upstream image, used as is | 428 | 11 | 68 | 55 | 107 | — |
| `pdrgcp/legacy-db` | upstream Dockerfile, unchanged | 151 | 4 | 157 | 142 | 141 | = postgres base + wal2json |
| `pdrgcp/fhir-python-upstream` | upstream Dockerfile, unchanged (`FROM python:3.12-slim` by tag upstream) | 103 | 0 | 94 | 109 | 108 | — |
| `pdrgcp/api` | **derived**: gateway/auth code copied to upstream's mount paths | 103 | 0 | 94 | 109 | 108 | identical to its base (no package added) |
| `pdrgcp/pipeline` | **derived**: upstream export, upstream requirements, JRE 21, make, Synthea jar (upstream checksum), pdr-step | 292 | 17 | 159 | 109 | 185 | python base 0 → 17 critical: **all 17 inside the Synthea v4.0.0 jar** pinned by upstream (HL7 FHIR core libraries, commons-text 1.9); a first build with `curl` had 33 (curl removed: download by Python) |

Not fixed here, by rule: upstream pins (Synthea, HAPI, postgres digest) are not changed in this
repository (CLAUDE.md); upgrades are an upstream decision. Licences: SPDX `licenseConcluded` /
`licenseDeclared` tallies per image in the summary (HAPI 123 and pipeline 96 packages without an
asserted licence, mostly Java archives). Publication (G-12) is not authorized; no image left this
machine. CI job for the images: not added (Docker Hub rate and duration); the local script is the
reproducible procedure — 0.3-06 stays **partial** on its "images CI green" criterion.

## G-08 lease spike (A-08, authenticated, 2026-12-11) — `g08/`

Class A (real GCP API, temporary project, synthetic data), redacted: `preflight.json`,
`inventory-after-provision.json`, `inventory-before-cleanup.json`, `inventory-after-cleanup.json`,
`iam-snapshot.json`, `cases-202645.json` (smoke) and `cases-202715.json` (battery, 35 results),
`requests-*.jsonl` (every API call: method, path, status), `audit-summary.json`,
`gcloud-journal.jsonl`, `cleanup.log`, `deadline-watcher.log`, `timeline.json`. Report: doc 24 §10;
comparison and recommendation: ADR 0013.

## S-01 token rotation (offline) — `s01-token-rotation.json`

Simulation against a local XML-API stand-in (doc 19, S-01 token expiry).
