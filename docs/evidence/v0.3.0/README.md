# Evidence v0.3.0 (offline)

Status: in progress, 2026-12-11. Level S; no GCP activity.

| Item | File | Result |
|---|---|---|
| 0.3-08 dependency scan | `supply-chain/pip-audit-pyyaml.json` | PyYAML 6.0.3: no known vulnerability (pip-audit 2.10.0) |
| 0.3-08 dependency scan | `supply-chain/pip-audit-checkov.json` | 96 packages; advisories in asteval 1.0.6 (fixed in 1.0.9, blocked by Checkov's pin), ecdsa 0.19.2 and orjson 3.13.0 (no fixed version): SD-02 |
| 0.3-08 reproducible install | `tools/requirements/*.txt`, `lock.sh` | `--require-hashes --no-deps` installs on Python 3.13 (container) and 3.14 (local); `pip check` clean |
