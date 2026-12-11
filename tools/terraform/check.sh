#!/usr/bin/env bash
# Offline Terraform checks (backlog 0.2-02, 0.2-05; brief §11). No backend, no credentials, no
# GCP call: `init -backend=false`, mocked providers in `terraform test`.
#
#   tools/terraform/check.sh              # fmt, validate, test (every campaign profile), TFLint, Checkov
#   tools/terraform/check.sh --mutations  # also: break a guardrail in a copy and require a failing test
#
# Needs the pinned toolchain from tools/terraform/install.sh. Provider downloads come from
# registry.terraform.io and are checked against the committed .terraform.lock.hcl files.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
export PATH="$ROOT/.tools/bin:$PATH"
export TFLINT_PLUGIN_DIR="$ROOT/.tools/tflint-plugins"
export CHECKPOINT_DISABLE=1
TF="$ROOT/infra/terraform"
unset GOOGLE_APPLICATION_CREDENTIALS GOOGLE_CREDENTIALS GOOGLE_OAUTH_ACCESS_TOKEN CLOUDSDK_AUTH_ACCESS_TOKEN || true

step() { printf '\n== %s\n' "$*"; }

step "terraform fmt"
terraform fmt -recursive -check -diff "$TF"

for root in bootstrap guardrails campaign; do
  step "validate $root"
  (cd "$TF/roots/$root" && terraform init -backend=false -input=false -lockfile=readonly -no-color >/dev/null &&
    terraform validate -no-color)
done

for mod in "$TF"/modules/*/; do
  (cd "$mod" && terraform init -backend=false -input=false -no-color >/dev/null && terraform validate -no-color >/dev/null) ||
    { echo "validate failed: $mod" >&2; exit 1; }
  rm -rf "$mod/.terraform" "$mod/.terraform.lock.hcl"
done
echo "modules: valid"

step "terraform test (mock providers)"
(cd "$TF/roots/bootstrap" && terraform test -no-color)
(cd "$TF/roots/guardrails" && terraform test -no-color)
for gp in "$TF"/profiles/guardrails/*.tfvars; do
  (cd "$TF/roots/guardrails" && terraform test -no-color -var-file="$gp")
done
for profile in "$TF"/profiles/*.tfvars; do
  echo "-- campaign with $(basename "$profile")"
  (cd "$TF/roots/campaign" && terraform test -no-color -var-file="$profile")
done

step "tflint"
tflint --init --config "$TF/.tflint.hcl" >/dev/null
tflint --recursive --chdir "$TF" --config "$TF/.tflint.hcl" --format compact

if [[ "${PDR_CHECKOV:-inline}" == "separate" ]]; then
  step "checkov: skipped here, runs in its own isolated job (SD-02; tools/terraform/checkov-isolated.sh)"
else
  step "checkov (every skip carries a reason inline; triage in docs/09-test-strategy.md §4)"
  checkov -d "$TF" --framework terraform --compact --quiet --skip-download
fi

if [[ "${1:-}" == "--mutations" ]]; then
  step "mutations: each must make the campaign test fail"
  work="$(mktemp -d)"
  trap 'rm -rf "$work"' EXIT
  mutate() { # file sed-expression description
    rm -rf "$work/infra" && cp -r "$ROOT/infra" "$work/infra"
    sed -i "$2" "$work/infra/terraform/$1"
    if cmp -s "$ROOT/infra/terraform/$1" "$work/infra/terraform/$1"; then
      echo "mutation did not apply: $3" >&2; exit 1
    fi
    if (cd "$work/infra/terraform/roots/campaign" && terraform init -backend=false -input=false -no-color >/dev/null &&
      terraform test -no-color -var-file="$TF/profiles/c1-smoke.tfvars" >/dev/null 2>&1); then
      echo "NOT DETECTED: $3" >&2; exit 1
    fi
    echo "detected: $3"
  }
  mutate modules/cloudsql/main.tf 's/ipv4_enabled    = false/ipv4_enabled    = true/' "public IPv4 on Cloud SQL"
  mutate modules/cloudsql/main.tf 's/enabled                        = false/enabled                        = true/' "backups on"
  mutate modules/run-job/main.tf 's/egress = "PRIVATE_RANGES_ONLY"/egress = "ALL_TRAFFIC"/' "job egress to all traffic"
  mutate modules/run-service/main.tf 's/INGRESS_TRAFFIC_INTERNAL_ONLY/INGRESS_TRAFFIC_ALL/' "public API ingress"
  mutate modules/run-service/main.tf 's/max_instance_count = 1/max_instance_count = 10/' "API scaling above one instance"
  mutate modules/gcs-bucket/main.tf 's/public_access_prevention    = "enforced"/public_access_prevention    = "inherited"/' "bucket public access prevention off"
  mutate modules/compute-vm/main.tf 's/for_each = var.external_ip ? \[1\] : \[\]/for_each = [1]/' "VM external IP always on"
  mutate roots/campaign/main.tf 's/pdr_deployment_id = var.deployment_id/pdr_deployment_id = "x"/' "deployment label wrong"
fi

echo
echo "terraform checks: OK"
