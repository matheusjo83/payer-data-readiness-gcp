"""Specification of the keyless S-02B evidence identity (A-20 §5). A proposal only.

Nothing here enables an API, creates an identity or grants a permission. The owner approves (or
not) under G-14. `tests/test_s02b_collectors.py` checks that every API method the collectors use
for the evidence identity is covered by the proposed custom role, and that no permission can
write.

Facts: no GCP organization exists (Q-03), so custom roles are created at project level in the
temporary project and disappear with it. Permission names are from the public IAM reference [D];
entries marked "verify" are confirmed in the G-14 dry run before use.
"""

from __future__ import annotations

from tools.s02b.collectors import METHODS

IDENTITY = {
    "name": "S-02B evidence reader",
    "kind": "service account in the temporary S-02B project, no keys (user-managed keys forbidden)",
    "use": "impersonated by the owner (roles/iam.serviceAccountTokenCreator granted to the owner on this account only); short-lived tokens",
    "scope": "the temporary S-02B project only; deleted with it",
    "never": ["Owner or Editor", "service account or HMAC keys", "roles/logging.privateLogViewer (Data Access logs)",
              "billing permissions", "write permissions of any kind", "organization policies or IAM Deny (no organization)"],
}

CUSTOM_ROLE = {
    "id": "pdrS02bEvidenceReader",
    "stage": "GA",
    "permissions": sorted({
        "resourcemanager.projects.get",
        "serviceusage.services.list",
        "cloudsql.instances.get",
        "cloudsql.instances.list",
        "cloudsql.users.list",
        "monitoring.timeSeries.list",
        "logging.logEntries.list",
        "iam.serviceAccounts.list",
        "iam.serviceAccountKeys.list",
    }),
}

PREDEFINED_ALTERNATIVE = {
    "roles": ["roles/monitoring.viewer", "roles/logging.viewer", "roles/cloudsql.viewer", "roles/iam.serviceAccountViewer",
              "roles/browser"],
    "pros": ["maintained by Google; no custom role to create and delete", "no risk of a missing permission after an API change"],
    "cons": ["each role carries many more read permissions than the collectors use (dashboards, alerting, all log views except private, "
             "backups, SSL certificates, ...)", "five bindings instead of one", "harder to prove least privilege in the evidence"],
}

OWNER_METHODS = {
    "cloudbilling.projects.getBillingInfo": "the billing link is read by the owner; no billing permission goes to the evidence identity",
    "billingbudgets.budgets.list": "budgets live on the billing account; read by the owner",
}

RECOMMENDATION = ("custom project-level role pdrS02bEvidenceReader with exactly the permissions above, bound to the keyless evidence "
                  "service account; predefined viewer roles as the fallback if a permission name cannot be verified in the dry run")

APIS = {
    "monitoring.googleapis.com": "new in the S-02B project: needed for disk bytes_used and quota (PG-WAL-01, M08/M09)",
    "logging.googleapis.com": "new in the S-02B project: Admin Activity entries.list (M10)",
    "sqladmin.googleapis.com": "already needed by the campaign",
    "iam.googleapis.com": "already needed by the campaign",
    "cloudresourcemanager.googleapis.com": "already needed by the campaign",
    "serviceusage.googleapis.com": "already needed to enable the others",
}


def evidence_sa_permissions() -> set[str]:
    out = set()
    for method, (perm, _svc, who, _sens) in METHODS.items():
        if who == "evidence_sa":
            out.add(perm.split(" ")[0])
    return out


WRITE_VERBS = ("create", "delete", "update", "set", "patch", "insert", "undelete", "enable", "disable", "actAs", "getAccessToken",
               "signBlob", "signJwt", "connect", "login", "export", "import", "restore", "clone", "failover", "restart")


def write_capable(perm: str) -> bool:
    verb = perm.rsplit(".", 1)[-1]
    return any(verb.lower().startswith(w.lower()) for w in WRITE_VERBS)
