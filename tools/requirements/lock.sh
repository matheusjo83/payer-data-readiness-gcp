#!/usr/bin/env bash
# Regenerate the hash-locked requirement files (SD-01, Q-18) in a clean python:3.13 container,
# universal markers (CI uses 3.13, developers may use newer), then audit them with pip-audit.
# Network: PyPI (packages, hashes) and the PyPI vulnerability database. No credentials.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")"
docker run --rm -v "$PWD":/w -w /w python:3.13-slim sh -c '
  pip install -q --disable-pip-version-check uv==0.9.5 pip-audit==2.10.0 >/dev/null
  for f in dev checkov; do
    uv pip compile --quiet --universal --generate-hashes --python-version 3.12 -o "$f.txt" "$f.in"
    sed -i "1i # Hash-locked (SD-01, Q-18). Source: tools/requirements/$f.in. Regenerate: tools/requirements/lock.sh" "$f.txt"
    pip-audit -r "$f.txt" --require-hashes --disable-pip --progress-spinner off || true
  done'
