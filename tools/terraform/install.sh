#!/usr/bin/env bash
# Install the pinned Infrastructure as Code toolchain into the git-ignored .tools/ directory
# (backlog 0.2-01). Nothing is installed system-wide and no cloud account is used.
#
# Provenance: copied from payer-data-readiness-aws `tools/terraform/install.sh` @
# 11c345adf06981a7af3a1e9c9f207067efbde64c (main, merged). MIT License, Copyright (c) 2026
# Matheus Julio de Oliveira. Changes: comments only (the TFLint ruleset is Google's, pinned in
# infra/terraform/.tflint.hcl). The pinned SHA-256 values were re-verified against the official
# terraform_1.17.3_SHA256SUMS and tflint v0.66.0 checksums.txt on 2026-12-11. Limitation kept from
# the source: the checksum files' own signatures (GPG, cosign) are not verified.
#
#   tools/terraform/install.sh            # then: export PATH="$PWD/.tools/bin:$PATH"
#
# Archives are verified against SHA-256 values pinned below, taken from the official checksum
# files of each release (releases.hashicorp.com, GitHub release assets) on 2026-12-07 (AWS) and
# re-verified on 2026-12-11 (GCP). A
# mismatch aborts the installation. Checkov is installed with pip into .tools/venv from a
# hash-locked requirements file (tools/requirements/checkov.txt, SD-01). The TFLint Google ruleset is fetched by `tflint --init` (version pinned in .tflint.hcl).
set -euo pipefail

TERRAFORM_VERSION=1.17.3
TFLINT_VERSION=0.66.0
CHECKOV_VERSION=3.4.14

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
TOOLS="$ROOT/.tools"
BIN="$TOOLS/bin"

case "$(uname -s)_$(uname -m)" in
  Linux_x86_64) PLATFORM=linux_amd64 ;;
  Linux_aarch64 | Linux_arm64) PLATFORM=linux_arm64 ;;
  Darwin_arm64) PLATFORM=darwin_arm64 ;;
  *) echo "unsupported platform: $(uname -s) $(uname -m)" >&2; exit 1 ;;
esac

terraform_sha256() {
  case "$1" in
    linux_amd64) echo c020da3e2b9e6ab1484119034bfe4233aa2b1669fc10e2455edded020ccd0510 ;;
    linux_arm64) echo f776c79bfd8ab9c2ddef36a2a2c27b8b44f9cd0ab56f7e6ce1e39e5884a985db ;;
    darwin_arm64) echo 1ec818694f4905a016f34daf131ea6e8a058d1c8fb031eca3b63a19d1f22d184 ;;
  esac
}

tflint_sha256() {
  case "$1" in
    linux_amd64) echo 22be11cadc25cd02401e94c0ccc91aa63467debb8485c2a755d98f4c0a9d1e2e ;;
    linux_arm64) echo 1105a0a5ddee7cdac7957a3475571a946b839192ea1bc0c722c6c4686001067e ;;
    darwin_arm64) echo 859b26af07ead7e65cee7eec9d050b2e2571dc28395b7a39191cae088cd67803 ;;
  esac
}

sha256() {
  if command -v sha256sum >/dev/null; then sha256sum "$1" | cut -d' ' -f1; else shasum -a 256 "$1" | cut -d' ' -f1; fi
}

# fetch URL EXPECTED_SHA256 BINARY_NAME: download into a fresh directory, verify, unzip one binary.
fetch() {
  local url=$1 expected=$2 name=$3 tmp
  tmp="$(mktemp -d)"
  trap 'rm -rf "$tmp"' RETURN
  curl -fsSL --proto '=https' --tlsv1.2 "$url" -o "$tmp/archive.zip"
  local actual
  actual="$(sha256 "$tmp/archive.zip")"
  if [[ "$actual" != "$expected" ]]; then
    echo "checksum mismatch for $url: expected $expected, got $actual" >&2
    exit 1
  fi
  python3 -I -c 'import sys, zipfile; zipfile.ZipFile(sys.argv[1]).extract(sys.argv[2], sys.argv[3])' \
    "$tmp/archive.zip" "$name" "$BIN"
  chmod +x "$BIN/$name"
}

mkdir -p "$BIN"

if [[ "$("$BIN/terraform" version 2>/dev/null | sed -n 1p)" != "Terraform v$TERRAFORM_VERSION" ]]; then
  fetch "https://releases.hashicorp.com/terraform/$TERRAFORM_VERSION/terraform_${TERRAFORM_VERSION}_${PLATFORM}.zip" \
    "$(terraform_sha256 "$PLATFORM")" terraform
fi

if [[ "$("$BIN/tflint" --version 2>/dev/null | sed -n 1p)" != "TFLint version $TFLINT_VERSION" ]]; then
  fetch "https://github.com/terraform-linters/tflint/releases/download/v$TFLINT_VERSION/tflint_${PLATFORM}.zip" \
    "$(tflint_sha256 "$PLATFORM")" tflint
fi

if [[ "${PDR_CHECKOV:-inline}" != "separate" && "$("$TOOLS/venv/bin/checkov" --version 2>/dev/null)" != "$CHECKOV_VERSION" ]]; then
  python3 -m venv "$TOOLS/venv"
  # SD-01 (Q-18): hash-locked, every transitive dependency pinned; --no-deps so nothing unlocked
  # can be pulled in. The lock pins checkov==$CHECKOV_VERSION (tests/test_supply_chain.py).
  "$TOOLS/venv/bin/pip" install --quiet --disable-pip-version-check --require-hashes --no-deps \
    -r "$ROOT/tools/requirements/checkov.txt"
fi
[[ "${PDR_CHECKOV:-inline}" == "separate" ]] || ln -sf ../venv/bin/checkov "$BIN/checkov"

"$BIN/terraform" version | sed -n 1p
"$BIN/tflint" --version | sed -n 1p
[[ "${PDR_CHECKOV:-inline}" == "separate" ]] || echo "Checkov $("$BIN/checkov" --version)"
