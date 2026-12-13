# Adopting the EEF in another provider repository (AWS, Azure, ...)

This guide is for payer-data-readiness-aws and payer-data-readiness-azure. Nothing here changes
those repositories; their owners decide when and how to adopt. GCP
(`eef/providers/gcp/`) is the first reference implementation, not the universal architecture.

## 1. Vendor the kit

1. Take `eef-kit-<version>.tar.gz` from this repository's `dist/eef/` and check it against its
   `.sha256` file.
2. Extract it at the root of the target repository. It contains `eef/{VERSION,contracts,core,
   templates,fixtures/synthetic,conformance,providers/_template}` and `KIT-MANIFEST.json`.
3. Do not edit the vendored parts. Record the kit version and SHA-256 in that repository's
   provenance file (like this repository's `upstream.lock`).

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

## 5. Prove conformance

```
python3 eef/conformance/run.py docs/evidence/eef --json conformance.json
```

and add it to that repository's CI. See `eef/conformance/acceptance.md`.

## 6. What must not change

Statuses, "missing is never zero", the 13 checkpoints, the cost kinds and the core fields are
shared. A new need goes to `platform.<cloud>` or `extensions.<name>` first; it enters the core
only through a new kit version agreed by the owner (`contracts/compatibility.md`).
