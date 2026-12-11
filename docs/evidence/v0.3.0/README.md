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
