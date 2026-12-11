"""Inventory adapters and conditional deleters per GCP service (backlog 0.4-02).

Offline: the HTTP transport is injected (`Http`), tests mock it; nothing here holds credentials
or calls GCP by itself. Request shapes follow the REST references [D] (read 2026-12-11):
Cloud Run Admin v2, Cloud SQL Admin v1, Cloud Storage JSON v1, Secret Manager v1, Compute v1,
Workflows v1, Cloud Scheduler v1.

- Listing follows `nextPageToken` (`pageToken` on the next request); a failed or malformed page
  records the service in `Inventory.failed`, so the inventory is never `complete` with a gap.
- Services of `AUDITED_SERVICES` that have no adapter here are recorded as failed ("no adapter"):
  an audit on that inventory is `audit-incomplete` by construction, never clean.
- Deletes send the precondition the API accepts, taken from the **assessed** listing (doc 23 §4):
  Cloud Run v2 and Secret Manager `etag`, Cloud Storage buckets `ifMetagenerationMatch`. A 412 or
  409 (`ABORTED`/`FAILED_PRECONDITION`) means the resource changed since assessment: not retried,
  re-assessed on the next run. Cloud SQL and Compute deletes have no such precondition [D]: the
  last-moment ownership check in cleanup is the only guard (residual risk, doc 23 §7).
- 404 on delete is "already gone" (idempotent).
"""

from __future__ import annotations

import urllib.parse
from dataclasses import dataclass
from typing import Callable

from .inventory import AUDITED_SERVICES, Inventory, Resource, res

# (method, url, query) -> (status, json body or None)
Http = Callable[[str, str, dict], tuple[int, dict | None]]


@dataclass(frozen=True)
class Spec:
    service: str
    kind: str
    url: str          # format string with {project} and {region}
    items: str        # field holding the list
    region_of: Callable[[dict], str]
    name_of: Callable[[dict], str]
    labels_of: Callable[[dict], dict]
    state_of: Callable[[dict], str]


def _last(path: str) -> str:
    return path.rsplit("/", 1)[-1]


REGION = "us-central1"
SPECS = (
    Spec("run.services", "run-service", "https://run.googleapis.com/v2/projects/{project}/locations/{region}/services",
         "services", lambda i: REGION, lambda i: _last(i["name"]), lambda i: i.get("labels", {}),
         lambda i: "DELETING" if i.get("deleteTime") else "ACTIVE"),
    Spec("run.jobs", "run-job", "https://run.googleapis.com/v2/projects/{project}/locations/{region}/jobs",
         "jobs", lambda i: REGION, lambda i: _last(i["name"]), lambda i: i.get("labels", {}),
         lambda i: "DELETING" if i.get("deleteTime") else "ACTIVE"),
    Spec("sql.instances", "sql-instance", "https://sqladmin.googleapis.com/v1/projects/{project}/instances",
         "items", lambda i: i.get("region", ""), lambda i: i["name"],
         lambda i: (i.get("settings") or {}).get("userLabels", {}), lambda i: i.get("state", "ACTIVE")),
    Spec("storage.buckets", "storage-bucket", "https://storage.googleapis.com/storage/v1/b",
         "items", lambda i: i.get("location", "").lower(), lambda i: i["name"], lambda i: i.get("labels", {}),
         lambda i: "ACTIVE"),
    Spec("secretmanager.secrets", "secret", "https://secretmanager.googleapis.com/v1/projects/{project}/secrets",
         "secrets", lambda i: "global", lambda i: _last(i["name"]), lambda i: i.get("labels", {}), lambda i: "ACTIVE"),
    Spec("compute.instances", "compute-instance",
         "https://compute.googleapis.com/compute/v1/projects/{project}/zones/{region}-a/instances",
         "items", lambda i: REGION, lambda i: i["name"], lambda i: i.get("labels", {}), lambda i: i.get("status", "ACTIVE")),
)


def _list_one(http: Http, spec: Spec, project: str, page_limit: int) -> list[tuple[Resource, dict]]:
    url = spec.url.format(project=project, region=REGION)
    q = {"project": project} if spec.service == "storage.buckets" else {}
    out, token = [], None
    for _ in range(page_limit):
        status, body = http("GET", url, {**q, **({"pageToken": token} if token else {})})
        if status != 200 or not isinstance(body, dict):
            raise RuntimeError(f"HTTP {status}")
        for item in body.get(spec.items, []) or []:
            r = res(spec.kind, spec.name_of(item), project, spec.region_of(item), spec.labels_of(item),
                    state=spec.state_of(item))
            out.append((r, item))
        token = body.get("nextPageToken")
        if not token:
            return out
    raise RuntimeError("page limit reached")


def _list_url(http: Http, url: str, q: dict, field: str, page_limit: int) -> list[dict]:
    out, token = [], None
    for _ in range(page_limit):
        status, body = http("GET", url, {**q, **({"pageToken": token} if token else {})})
        if status != 200 or not isinstance(body, dict):
            raise RuntimeError(f"HTTP {status}")
        out += body.get(field, []) or []
        token = body.get("nextPageToken")
        if not token:
            return out
    raise RuntimeError("page limit reached")


def _sql_children(http: Http, inv: Inventory, raw: dict, project: str, page_limit: int) -> None:
    """A-11 §11 (S-02 priority): backups and unfinished operations of every listed instance.
    Backups carry no labels: they belong to their instance (`<instance>/<id>`). Operations that are
    not DONE are recorded as `sql-operation` resources so an audit sees them pending."""
    if "sql.instances" not in inv.listed:
        for svc in ("sql.backups", "sql.operations"):
            inv.failed[svc] = "instances not listed"
        return
    base = f"https://sqladmin.googleapis.com/v1/projects/{project}"
    instances = [r for r in inv.resources if r.kind == "sql-instance"]
    for svc, kind in (("sql.backups", "sql-backup"), ("sql.operations", "sql-operation")):
        try:
            for inst in instances:
                if kind == "sql-backup":
                    items = _list_url(http, f"{base}/instances/{inst.name}/backupRuns", {}, "items", page_limit)
                else:
                    items = [o for o in _list_url(http, f"{base}/operations", {"instance": inst.name}, "items", page_limit)
                             if o.get("status") != "DONE"]
                for it in items:
                    ident = str(it.get("id") or it.get("name"))
                    r = res(kind, f"{inst.name}/{ident}", project, inst.region, inst.label,
                            state=str(it.get("status", "ACTIVE")))
                    inv.resources.append(r)
                    raw[r.key] = it
        except Exception as exc:  # noqa: BLE001
            inv.failed[svc] = f"{type(exc).__name__}: {exc}"[:200]
            continue
        inv.listed.add(svc)


def inventory(http: Http, project: str, page_limit: int = 50) -> tuple[Inventory, dict[str, dict]]:
    """Returns the inventory and, per resource key, the raw item (for preconditions)."""
    inv, raw = Inventory(), {}
    for spec in SPECS:
        try:
            pairs = _list_one(http, spec, project, page_limit)
        except Exception as exc:  # noqa: BLE001 - a gap is recorded, never hidden
            inv.failed[spec.service] = f"{type(exc).__name__}: {exc}"[:200]
            continue
        inv.listed.add(spec.service)
        for r, item in pairs:
            inv.resources.append(r)
            raw[r.key] = item
    _sql_children(http, inv, raw, project, page_limit)
    for service in AUDITED_SERVICES:
        if service not in inv.listed and service not in inv.failed:
            inv.failed[service] = "no adapter (0.4-02 covers a subset)"
    return inv, raw


class Changed(RuntimeError):
    """The resource changed since assessment (precondition failed): re-assess, do not retry."""


def delete_request(r: Resource, item: dict) -> tuple[str, str, dict]:
    """Method, URL and query of the conditional delete for an assessed resource."""
    p = r.project
    if r.kind == "run-service":
        return "DELETE", f"https://run.googleapis.com/v2/projects/{p}/locations/{r.region}/services/{r.name}", {"etag": item["etag"]}
    if r.kind == "run-job":
        return "DELETE", f"https://run.googleapis.com/v2/projects/{p}/locations/{r.region}/jobs/{r.name}", {"etag": item["etag"]}
    if r.kind == "secret":
        return "DELETE", f"https://secretmanager.googleapis.com/v1/projects/{p}/secrets/{r.name}", {"etag": item["etag"]}
    if r.kind == "storage-bucket":
        return ("DELETE", f"https://storage.googleapis.com/storage/v1/b/{urllib.parse.quote(r.name, safe='')}",
                {"ifMetagenerationMatch": str(item["metageneration"])})
    if r.kind == "sql-instance":
        return "DELETE", f"https://sqladmin.googleapis.com/v1/projects/{p}/instances/{r.name}", {}
    if r.kind == "compute-instance":
        return "DELETE", f"https://compute.googleapis.com/compute/v1/projects/{p}/zones/{r.region}-a/instances/{r.name}", {}
    raise ValueError(f"no deleter for {r.kind}")


def deleter(http: Http, raw: dict[str, dict]) -> Callable[[Resource], str | None]:
    """A `cleanup.Executor` deleter: returns a long-running operation name, or None when done."""
    def delete(r: Resource) -> str | None:
        method, url, q = delete_request(r, raw[r.key])
        status, body = http(method, url, q)
        if status == 404:
            return None
        if status in (409, 412):
            raise Changed(f"{r.kind} changed since assessment (HTTP {status})")
        if status not in (200, 202, 204):
            raise RuntimeError(f"HTTP {status}")
        if isinstance(body, dict) and body.get("name"):
            if "done" in body:  # google.longrunning.Operation (Cloud Run, Secret Manager none)
                return None if body["done"] else body["name"]
            if "status" in body:  # Cloud SQL / Compute operation
                return None if body["status"] == "DONE" else body["name"]
        return None
    return delete
