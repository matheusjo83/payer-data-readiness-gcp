"""A201-F3: independent post-cleanup audit for S-02B (A-21 §5). Offline; nothing is called.

The temporary evidence identity is deleted during cleanup, so it cannot verify cleanup. Every
post-deletion read runs as the **audit identity**: the owner's own user credentials (no new
identity, no new grant; the owner already holds these read permissions as project owner and as
billing account administrator). The evidence identity is never used after cleanup starts.

Verdict rules (positive evidence only):
- a 2xx answer that shows the expected end state confirms the check;
- a 2xx answer that shows something else is a residual (`present`, `still_active`, `enabled`);
- 404 on a child resource while its parent is visible confirms absence (`absent`);
- 404 on the project itself, 401 and 403 are `unverifiable` (no access is not absence);
- 429, 5xx, timeouts, incomplete listings and deadlines are `unavailable` (retry later; not absence);
- after the project is DELETE_REQUESTED, child APIs may refuse reads; children are then
  `implied_by_project_deletion` (recorded as such, not as directly verified absence).

`audit_status` is `audit-complete` only when every required check is confirmed and the audit
identity is independent of the evidence identity; otherwise `audit-incomplete`, listing what
could not be confirmed; `audit-failed` when a residual is positively seen.
"""

from __future__ import annotations

from typing import Callable

from tools.s02b import api as A

CRM = "https://cloudresourcemanager.googleapis.com/v3"
BILLING = "https://cloudbilling.googleapis.com/v1"
BUDGETS = "https://billingbudgets.googleapis.com/v1"
SQLADMIN = "https://sqladmin.googleapis.com/v1"
IAM = "https://iam.googleapis.com/v1"

AUDIT_IDENTITY = {
    "who": "the owner (user credentials, interactive login on the owner's workstation)",
    "why": "independent of the temporary evidence identity, which is deleted in cleanup; no new identity or grant is needed",
    "not": "the evidence service account, the watcher's identity or any automation identity",
    "scope": "read-only calls on the temporary project and on the billing account's budgets",
}

# check -> (API method, permission held by the owner, phase, what is collected)
AUDIT_METHODS = {
    "project": ("cloudresourcemanager.projects.get", "resourcemanager.projects.get", "after deletion request",
                "lifecycle state (DELETE_REQUESTED expected)"),
    "billing": ("cloudbilling.projects.getBillingInfo", "resourcemanager.projects.get [verify: plus billing access on the account]",
                "after unlink", "billingEnabled false expected"),
    "instances": ("sqladmin.instances.list", "cloudsql.instances.list", "after deletion", "no instance expected"),
    "service_accounts": ("iam.serviceAccounts.list", "iam.serviceAccounts.list", "after deletion", "no campaign service account expected"),
    "budgets": ("billingbudgets.budgets.list", "billing.budgets.list (billing account)", "after budget deletion",
                "no budget filtered on the campaign project expected"),
}
LOCAL_CHECKS = {
    "watcher": "the independent watcher process reported a final state and exited (its own status file and exit code)",
    "credentials": "local impersonation configuration and cached short-lived tokens for the evidence identity removed; "
                   "the identity itself is deleted, so no new token can be minted",
}
REQUIRED = tuple(AUDIT_METHODS) + tuple(LOCAL_CHECKS)


def classify_error(err: A.ApiError, child_of_visible_parent: bool) -> str:
    if err.kind == "not_found" or err.status == 404:
        return "absent" if child_of_visible_parent else "unverifiable"
    if err.status in (401, 403) or err.kind in (A.AUTH, A.AUTHZ):
        return "unverifiable"
    return "unavailable"


def _get(c: A.ApiClient, url: str, method: str, record: dict):
    record["methods"].append(method)
    try:
        return True, c.get(url, api_method=method), None
    except A.ApiError as e:
        record["errors"].append(e.as_dict())
        return False, None, e


def _list(c: A.ApiClient, url: str, key: str, method: str, record: dict, params: dict | None = None):
    record["methods"].append(method)
    try:
        items, meta = c.list(url, key, params or {}, method)
        return True, (items, meta), None
    except A.ApiError as e:
        record["errors"].append(e.as_dict())
        return False, None, e


def audit(client: Callable[[], A.ApiClient], project: str, billing_account: str, *, independent: bool,
          campaign_label: str = "s02b", local: dict | None = None) -> dict:
    """Run the post-cleanup audit with the audit identity's client. `local` holds the watcher and
    credential observations made on the owner's workstation ({check: {"verdict": ..., "detail": ...}})."""
    c = client()
    rec = {"identity": "audit (owner)" if independent else "NOT independent", "methods": [], "errors": [], "checks": {}}
    checks = rec["checks"]

    ok, proj, err = _get(c, f"{CRM}/projects/{project}", "cloudresourcemanager.projects.get", rec)
    state = (proj or {}).get("state")
    if ok:
        checks["project"] = {"state": state, "verdict": "delete_requested" if state == "DELETE_REQUESTED" else "still_active"}
    else:
        checks["project"] = {"state": None, "verdict": classify_error(err, False), "reason": err.kind}
    deleted = checks["project"]["verdict"] == "delete_requested"
    visible = ok

    ok, bill, err = _get(c, f"{BILLING}/projects/{project}/billingInfo", "cloudbilling.projects.getBillingInfo", rec)
    if ok:
        en = bill.get("billingEnabled")
        checks["billing"] = {"enabled": en, "verdict": "disabled" if en is False else ("enabled" if en is True else "unverifiable")}
    else:
        checks["billing"] = {"enabled": None, "verdict": classify_error(err, False), "reason": err.kind}

    for name, url, key, method in (("instances", f"{SQLADMIN}/projects/{project}/instances", "items", "sqladmin.instances.list"),
                                   ("service_accounts", f"{IAM}/projects/{project}/serviceAccounts", "accounts", "iam.serviceAccounts.list")):
        ok, got, err = _list(c, url, key, method, rec)
        if ok:
            items, meta = got
            if not meta.get("complete", True):
                checks[name] = {"count": None, "verdict": "unavailable", "reason": "incomplete listing"}
            else:
                checks[name] = {"count": len(items), "verdict": "absent" if not items else "present"}
        else:
            v = classify_error(err, visible)
            if v in ("unverifiable", "unavailable") and deleted:
                v = "implied_by_project_deletion"
            checks[name] = {"count": None, "verdict": v, "reason": err.kind}

    ok, got, err = _list(c, f"{BUDGETS}/billingAccounts/{billing_account}/budgets", "budgets", "billingbudgets.budgets.list", rec)
    if ok:
        items, meta = got
        mine = [b for b in items if f"projects/{project}" in str((b.get("budgetFilter") or {}).get("projects", []))]
        checks["budgets"] = ({"count": len(mine), "verdict": "absent" if not mine else "present"} if meta.get("complete", True)
                             else {"count": None, "verdict": "unavailable", "reason": "incomplete listing"})
    else:
        checks["budgets"] = {"count": None, "verdict": classify_error(err, False), "reason": err.kind}

    for name in LOCAL_CHECKS:
        obs = (local or {}).get(name)
        checks[name] = {"verdict": obs.get("verdict", "unverifiable"), "detail": obs.get("detail", "")} if obs else \
            {"verdict": "unverifiable", "detail": "no local observation recorded"}

    rec["api_attempts"] = c.attempts
    rec["audit_status"], rec["open"] = status(checks, independent)
    rec["verified"] = sorted(k for k, v in checks.items() if v["verdict"] in CONFIRMED.get(k, set()))
    rec["not_verified"] = sorted(k for k, v in checks.items() if v["verdict"] in NOT_POSITIVE)
    rec["project_state"] = checks["project"]["state"]          # as read, never assumed
    rec["cleanup_claim"] = {"audit-complete": "cleanup verified by the independent audit",
                            "audit-incomplete": "cleanup NOT fully verified: unknown items stay unknown",
                            "audit-failed": "cleanup failed: residual resources seen"}[rec["audit_status"]]
    rec["follow_up"] = follow_up(rec)
    return rec


def follow_up(rec: dict) -> list[dict]:
    """What the owner repeats after an incomplete or failed audit (A-21.1 §4)."""
    out = []
    for k in rec["open"]:
        if k in AUDIT_METHODS:
            out.append({"check": k, "action": f"repeat {AUDIT_METHODS[k][0]} as the owner",
                        "when": "within the window, again 24 h later, and before the 30-day project purge"})
        elif k in LOCAL_CHECKS:
            out.append({"check": k, "action": f"confirm locally: {LOCAL_CHECKS[k]}", "when": "before closing the campaign"})
        else:
            out.append({"check": k, "action": "re-run the audit with an independent identity", "when": "before closing the campaign"})
    if rec["audit_status"] == "audit-failed":
        out.append({"check": "residuals", "action": "continue cleanup until removed; open an incident", "when": "immediately"})
    return out


CONFIRMED = {"project": {"delete_requested"}, "billing": {"disabled"}, "instances": {"absent"},
             "service_accounts": {"absent"}, "budgets": {"absent"}, "watcher": {"stopped"}, "credentials": {"revoked"}}
RESIDUAL = {"still_active", "enabled", "present", "running", "not_revoked"}
NOT_POSITIVE = {"unverifiable", "unavailable", "implied_by_project_deletion"}


def status(checks: dict, independent: bool) -> tuple[str, list[str]]:
    residual = [k for k, v in checks.items() if v["verdict"] in RESIDUAL]
    if residual:
        return "audit-failed", residual
    open_ = [k for k in REQUIRED if checks.get(k, {}).get("verdict") not in CONFIRMED[k]]
    if not independent:
        open_.append("audit identity not independent of the evidence identity")
    return ("audit-complete" if not open_ else "audit-incomplete"), open_
