# Evidence v0.2.0 (offline)

Status: offline evidence, level S and simulation only, 2026-12-11. Nothing here was produced by
GCP; nothing was created, authenticated or billed (spend USD 0.00).

## Reproduce

```
tools/terraform/install.sh                 # pinned Terraform 1.17.3, TFLint 0.66.0, Checkov 3.4.14
tools/terraform/check.sh --mutations       # fmt, validate (no backend), terraform test, TFLint, Checkov, 8 mutations
python3 -m unittest discover -s tests      # 128 tests
python3 tools/checks/check_repo.py && python3 tools/checks/check_provenance.py
python3 tools/checks/check_terraform.py && python3 tools/checks/check_workflows.py
python3 tools/iam/check_policy.py
python3 tools/cost/estimate.py --json cost/estimate.json
```

Results as of the v0.2.0 commits: doc 09 §3 (inventory), §4 (Checkov triage).

## Sources read for v0.2.0 (official documentation, unauthenticated, 2026-12-11)

| Topic | Source | Used for |
|---|---|---|
| Overwriting a Cloud Storage object needs `storage.objects.create` **and** `storage.objects.delete`: "In order to replace existing objects, both storage.objects.create and storage.objects.delete permissions are required." | docs.cloud.google.com/storage/docs/access-control/iam-permissions | doc 10 §3 correction, threat T-18 |
| Request preconditions (`ifGenerationMatch`, 0 = object must not exist, HTTP 412 on failure) | docs.cloud.google.com/storage/docs/request-preconditions | lease protocol, `GCSStore`, fake store |
| `google_storage_bucket.retention_policy.retention_period` is a string in provider 8.12.0 | provider schema (`terraform providers schema -json`, local) | gcs-bucket module and bootstrap test |
| Action tags resolved to commit SHAs (`actions/checkout` v7.0.1, `actions/setup-python` v7.1.0, `actions/upload-artifact` v7.0.2, `google-github-actions/auth` v3.0.0) | `git ls-remote` on the public repositories | CI and templates pinned by SHA |

## Findings recorded

- GCS lease cannot be made undeletable (T-18): difference from AWS, mitigated, documented.
- The C1 forged-registry path exceeded the C1 limit with an 8 h cap: cap default lowered to 6 h
  (Q-17).
- Budget alerts alone do not protect C1 (24 h billing-delay scenario USD 16.69 for C1).
- Checkov CKV_GCP_125 expects a `sub` comparison by name; the design compares numeric IDs (skip
  justified, doc 09 §4).
