# Adopting the EEF in another provider repository (AWS, Azure, ...)

This guide is for payer-data-readiness-aws and payer-data-readiness-azure. Nothing here changes
those repositories; their owners decide when and how to adopt. GCP
(`eef/providers/gcp/`) is the first reference implementation, not the universal architecture.

## 1. Vendor the kit (exact procedure)

Requirements: Python 3.12 or later (tested on 3.12, 3.13 and 3.14), standard library only, no
cloud credentials, no network.

1. Download the release assets of tag `eef-kit-v<version>` from payer-data-readiness-gcp
   (`eef-kit-<version>.tar`, `eef-kit-<version>.tar.sha256`, `KIT-MANIFEST.json`) into a new,
   empty directory outside the target repository.
2. Verify the digest: `sha256sum -c eef-kit-<version>.tar.sha256` (it must print `OK`) and
   compare it with the digest in the release notes.
3. Inspect before extracting: `tar -tvf eef-kit-<version>.tar` must list only relative paths
   (`README-KIT.txt`, `KIT-MANIFEST.json`, `eef/...`), regular files, mode 0644, owner
   0/0. Extract safely:
   `python3 -I -c "import tarfile,sys; tarfile.open(sys.argv[1]).extractall(sys.argv[2], filter='data')" eef-kit-<version>.tar kit/`
4. Run the suite in the extracted copy before vendoring:
   `cd kit && env -i PATH=/usr/bin:/bin HOME="$(mktemp -d)" python3 -I eef/conformance/run.py eef/fixtures/synthetic/valid`
   (all checks K1-K9 must pass).
5. In a branch of the target repository, copy `kit/eef/` and `kit/KIT-MANIFEST.json` to its root
   (`eef/LICENSE` carries the kit's MIT licence; the repository's own `LICENSE` is untouched).
6. Create `eef.lock` at the repository root (format in `eef/GOVERNANCE.md` §5) with the tar digest,
   `sha256sum KIT-MANIFEST.json`, the source tag and commit, and the adapter name and version.
7. Never edit the vendored parts. Conformance K9 fails on any modified or added shared file and
   when `KIT-MANIFEST.json` no longer matches `eef.lock`. Fixes go upstream (GOVERNANCE §7).

## 2. Create the provider package

Copy `eef/providers/_template/` to `eef/providers/<cloud>/` and fill in:

| file | what to write |
|---|---|
| `catalog.py` | one entry per collector with API/source, minimum read-only permissions, data format, checkpoints, limitations, possible cost (labelled [P]/[E]), sensitivity, error behaviour, authorization needed |
| `collectors.py` | `collect(ctx, mode="offline")` per collector returning an `eef.core.assemble` fragment; live mode refuses until that repository authorizes it |
| `patterns.py` | `PACK`: regular expressions for the cloud's identifiers (account ids, ARNs, subscription and tenant ids, resource ids, endpoints, keys) |
| `style.py` | `STYLE`: `provider_label`, colours, `icons` (category → official icon name), `icon_note` |
| `retro.py` (optional) | builders that rebuild documents from that repository's preserved evidence |
| `contracts/platform/<cloud>-v1.schema.json` | the `platform.<cloud>` extension (replaces the v0.1 placeholder) |

## 3. Collector mapping (guidance, to be verified by each repository)

The neutral categories map to native services. Examples only; each repository checks names,
permissions and prices itself:

| neutral need | GCP (reference) | AWS (example) | Azure (example) |
|---|---|---|---|
| resource inventory | Cloud Asset Inventory | AWS Config / Resource Explorer | Azure Resource Graph |
| account / project state | Resource Manager | Organizations / account | Subscriptions / resource groups |
| database | Cloud SQL Admin | RDS / Aurora describe | Azure Database for PostgreSQL |
| object store | Cloud Storage | S3 | Blob Storage |
| document store / lease | Firestore | DynamoDB | Cosmos DB |
| batch / containers | Cloud Run jobs | ECS / Batch / Lambda | Container Apps jobs |
| orchestration | Workflows | Step Functions | Logic Apps / Durable Functions |
| registry | Artifact Registry | ECR | Azure Container Registry |
| metrics | Cloud Monitoring | CloudWatch | Azure Monitor |
| audit | Cloud Audit Logs | CloudTrail | Activity Log |
| identity | IAM service accounts | IAM roles | Entra ID / managed identities |
| billing (manual) | Billing reports CSV | Cost Explorer / CUR (manual CSV) | Cost Management export (manual CSV) |

## 4. Diagrams

Keep `eef/templates/diagram-layout.json` (provider boundary, region, persistent control plane,
temporary campaign environment with identity/security, orchestration, processing, persistence,
observability lanes, and the operational lifecycle). Supply the cloud's own colours and icon
names in `style.py`. Embed official icons only after checking their licence.

## 5. Prove conformance and add it to CI

```
python3 -I eef/conformance/run.py eef/fixtures/synthetic/valid docs/evidence/eef --json conformance.json
python3 -I eef/conformance/run.py eef/fixtures/synthetic/valid --render /tmp/eef-preview   # optional: reports
```

Add the first command to that repository's CI (a required check is the owner's decision). See
`eef/conformance/acceptance.md`. Minimal synthetic documents for the provider already exist:
`eef/fixtures/synthetic/valid/aws-minimal.json` and `azure-minimal.json`; example colours (not
official branding) in `eef/fixtures/synthetic/styles/`.

## 6. Updating the kit

Follow `eef/GOVERNANCE.md` §7: replace the vendored parts from the new verified tar in one pull
request, update `eef.lock`, run the suite and the repository's tests. Never merge a partial
update.

## 7. What must not change

Statuses, "missing is never zero", the 13 checkpoints, the cost kinds and the core fields are
shared. A new need goes to `platform.<cloud>` or `extensions.<name>` first; it enters the core
only through a new kit version agreed by the owner (`contracts/compatibility.md`).
