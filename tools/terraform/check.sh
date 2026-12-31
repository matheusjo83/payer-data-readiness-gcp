#!/usr/bin/env bash
# Offline Terraform checks (backlog 0.2-02, 0.2-05; brief §11). No backend, no credentials, no
# GCP call: `init -backend=false`, mocked providers in `terraform test`.
#
#   tools/terraform/check.sh              # fmt, validate, test (every campaign profile), TFLint, Checkov
#   tools/terraform/check.sh --mutations  # also: break a guardrail in a copy and require a failing test; every required test accounted for
#
# Modules and mutations run PDR_TF_JOBS at a time (default: one per processor). Before the mutations, the same test must pass on an
# unchanged copy, and a mutation counts as detected only if `terraform init` worked, every test ran, and exactly the expected ones failed: without that, a copy
# that cannot run at all would look like a detection (CI-PAR, doc 106).
# One init per copy, baseline and parallel runs: approach of payer-data-readiness-aws `tools/checks/iam_mutations.py` @ 8d51047
# (MIT License, Copyright (c) 2026 Matheus Julio de Oliveira); written again for this file.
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

# The modules have no lock file of their own. They use the providers that the three roots above just installed and checked against
# their locks, so nothing is downloaded here and the runs do not share a writable directory.
PROVIDERS="$(mktemp -d)"
trap 'rm -rf "$PROVIDERS"' EXIT
for root in bootstrap guardrails campaign; do
  cp -rL "$TF/roots/$root/.terraform/providers/." "$PROVIDERS/"
done
JOBS="${PDR_TF_JOBS:-$(nproc)}"
validate_module() {
  (cd "$1" && terraform init -backend=false -input=false -no-color -plugin-dir="$PROVIDERS" >/dev/null && terraform validate -no-color >/dev/null) ||
    { echo "validate failed: $1" >&2; return 1; }
  rm -rf "$1/.terraform" "$1/.terraform.lock.hcl"
}
export -f validate_module
export PROVIDERS
printf '%s\0' "$TF"/modules/*/ | xargs -0 -P "$JOBS" -I{} bash -euo pipefail -c 'validate_module "$1"' _ {}
echo "modules: valid"

step "terraform test (mock providers)"
# The exit code is not enough: without the test file, `terraform test` says "Success! 0 passed" and exits 0. Each execution leaves its
# results in RESULTS, and accounted.py compares them with required_tests.json at the end.
RESULTS="$(mktemp -d)"
trap 'rm -rf "$PROVIDERS" "$RESULTS"' EXIT
root_test() { # root, name of the execution, arguments
  local root="$1" out="$RESULTS/$2.json"; shift 2
  (cd "$TF/roots/$root" && terraform test -no-color -json "$@") >"$out" || { echo "terraform test failed: $(basename "$out" .json)" >&2; cat "$out" >&2; return 1; }
  echo "$(basename "$out" .json): $(tail -n 1 "$out" | sed -E 's/.*"@message": ?"([^"]*)".*/\1/')"
}
root_test bootstrap bootstrap
root_test guardrails guardrails
for gp in "$TF"/profiles/guardrails/*.tfvars; do
  root_test guardrails "guardrails@$(basename "$gp")" -var-file="$gp"
done
for profile in "$TF"/profiles/*.tfvars; do
  root_test campaign "campaign@$(basename "$profile")" -var-file="$profile"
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
  trap 'rm -rf "$work" "$PROVIDERS" "$RESULTS"' EXIT
  export ROOT TF work RESULTS
  campaign_test() { # copy; the result of `terraform test`, or 90 when it could not start
    cd "$1/infra/terraform/roots/campaign" || return 90
    terraform init -backend=false -input=false -no-color -plugin-dir="$PROVIDERS" >/dev/null || return 90
    terraform test -no-color -json -var-file="$TF/profiles/c1-smoke.tfvars" >"$1/test.log" 2>"$1/test.err"
  }
  copy() { # number
    mkdir "$work/$1" && cp -r "$ROOT/infra" "$work/$1/infra" && rm -rf "$work/$1"/infra/terraform/roots/*/.terraform
  }
  mutate() { # number file sed-expression description
    copy "$1"
    sed -i "$3" "$work/$1/infra/terraform/$2"
    if cmp -s "$ROOT/infra/terraform/$2" "$work/$1/infra/terraform/$2"; then
      echo "mutation did not apply: $4" >&2; return 1
    fi
    local rc=0
    (campaign_test "$work/$1") || rc=$?
    if [[ $rc -eq 0 ]]; then echo "NOT DETECTED: $4" >&2; return 1; fi
    if [[ $rc -eq 90 ]] || ! python3 "$ROOT/tools/terraform/accounted.py" "$work/$1/test.log" --mutation "$4"; then
      { echo "the tests did not run as expected (exit $rc), so nothing was shown: $4"; echo "-- end of its log:"; tail -n 40 "$work/$1/test.log" "$work/$1/test.err" 2>/dev/null || true; } >&2
      return 1
    fi
    cp "$work/$1/test.log" "$RESULTS/mutation@$4.json"
    echo "detected: $4"
  }
  export -f campaign_test copy mutate
  copy baseline
  (campaign_test "$work/baseline") || { echo "baseline: the unchanged copy does not pass; the mutations would prove nothing" >&2; exit 1; }
  echo "baseline: the unchanged copy passes"
  mutations=(
    modules/cloudsql/main.tf 's/ipv4_enabled    = false/ipv4_enabled    = true/' "public IPv4 on Cloud SQL"
    modules/cloudsql/main.tf 's/enabled                        = false/enabled                        = true/' "backups on"
    modules/run-job/main.tf 's/egress = "PRIVATE_RANGES_ONLY"/egress = "ALL_TRAFFIC"/' "job egress to all traffic"
    modules/run-service/main.tf 's/INGRESS_TRAFFIC_INTERNAL_ONLY/INGRESS_TRAFFIC_ALL/' "public API ingress"
    modules/run-service/main.tf 's/max_instance_count = 1/max_instance_count = 10/' "API scaling above one instance"
    modules/gcs-bucket/main.tf 's/public_access_prevention    = "enforced"/public_access_prevention    = "inherited"/' "bucket public access prevention off"
    modules/compute-vm/main.tf 's/for_each = var.external_ip ? \[1\] : \[\]/for_each = [1]/' "VM external IP always on"
    roots/campaign/main.tf 's/pdr_deployment_id = var.deployment_id/pdr_deployment_id = "x"/' "deployment label wrong"
  )
  for ((n = 0; n < ${#mutations[@]}; n += 3)); do
    printf '%s\0' "$n" "${mutations[@]:n:3}"
  done | xargs -0 -n 4 -P "$JOBS" bash -euo pipefail -c 'mutate "$@"' _

  step "every required test accounted for"
  python3 "$ROOT/tools/terraform/accounted.py" --all "$RESULTS"
fi

echo
echo "terraform checks: OK"
