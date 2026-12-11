# 12. Workload Identity Federation for GitHub Actions

Status: accepted (ADR 0007, brief §3); trust conditions **not considered sufficient until the
isolated authentication test (G-07) validates them**. Nothing is created. Creating a pool, provider or service account is gate
G-07 and requires separate authorization. Labels as in document 03.

## 1. Facts from the official documentation [D]

- For GitHub, Google "must" be configured with an **attribute condition** that restricts tokens to
  your organization or owner, because GitHub uses a single issuer for everyone.
- Map at least `google.subject = assertion.sub`. Use the **numeric** `repository_id` and
  `repository_owner_id`, not names: names can be re-registered after deletion (cybersquatting).
- Every claim used in a condition must be mapped. `google.subject` is limited to **127 characters**.
- Two ways to grant access: direct resource access to a `principal://` / `principalSet://`
  identity, or **service account impersonation**.

## 2. Design

**Pool** `pdr-github` and **provider** `github-actions` in the control project.

Attribute mapping:

```
google.subject            = assertion.sub
attribute.repository_id   = assertion.repository_id
attribute.owner_id        = assertion.repository_owner_id
attribute.ref             = assertion.ref
attribute.environment     = assertion.environment
attribute.job_workflow    = assertion.job_workflow_ref
attribute.env_workflow    = assertion.environment + "|" + assertion.job_workflow_ref.split("@")[0]
```

Provider attribute condition (rejects everything else at token exchange):

```
assertion.repository_owner_id == "<OWNER_ID>" &&
assertion.repository_id       == "<REPO_ID>"  &&
assertion.ref                 == "refs/heads/main" &&
has(assertion.environment)
```

`<OWNER_ID>` and `<REPO_ID>` are read from the GitHub API when the repository exists (it does not
yet) and kept out of public evidence. `assertion.ref` is present in environment-scoped tokens even
though the `sub` then names the environment instead of the branch [H: AWS found that an environment
job never receives a branch **subject** [I]; the separate `ref` claim must be verified in the
authentication test].

**Binding per service account** (impersonation, `roles/iam.workloadIdentityUser`), each bound to
exactly one environment and workflow file:

```
principalSet://iam.googleapis.com/projects/<N>/locations/global/workloadIdentityPools/pdr-github/
  attribute.env_workflow/gcp-campaign-cleanup|<owner>/<repo>/.github/workflows/cleanup.yml
```

Impersonation (rather than direct resource access) is chosen so every role lands on a named SA
that the audit and the watchdog's deny-lists can reason about, and so access tokens are short-lived
SA tokens. Default SA access-token lifetime is one hour; extending it needs an organization policy
(`iam.allowServiceAccountCredentialLifetimeExtension`), **unavailable without an organization**, so long jobs re-mint through the external-account credential file, which refreshes by
requesting a new GitHub OIDC token [H, verify].

## 3. Differences from AWS (do not copy literally)

| AWS [I] | GCP |
|---|---|
| Trust policy per role on `sub` with `StringEquals`; V-1 asked whether IAM evaluates `job_workflow_ref` | The provider condition is a CEL expression over **any** mapped claim, evaluated at token exchange [D]; per-SA binding on a composite attribute. Still verified by a real exchange, not assumed |
| Immutable subject `repo:OWNER@ID/REPO@ID:…` used in trust | IDs are compared directly as claims; the subject format does not matter for authorization here |
| Role ARNs kept as GitHub secrets | SA emails and the provider resource name kept as **environment secrets**, so logs mask them |

## 4. Isolated authentication test (gate G-07)

A workflow `gcp-oidc-check.yml` on `main`, environment `gcp-oidc-check`, bound to a temporary
SA with **no roles** except `iam.serviceAccounts.getAccessToken` on itself through WIF. Steps:
exchange the token, call `https://www.googleapis.com/oauth2/v3/tokeninfo` on the access token, print
only non-identifying fields. Negative cases: the same workflow from a branch, a different
environment, and a different workflow file must fail at the exchange. Lifecycle of the temporary
SA, its binding and the workflow (creation, audit-log review, retirement) is written before the
test, as AWS did for its temporary role (0.8-03 [I]).
