"""IAM policy model (infra/iam/policy.json) and an offline permission simulator.

The simulator answers "does principal P hold permission X on resource R?" from the model alone.
It is **level S evidence** (static): it shows the model is internally consistent with the
expectations written next to it, never that Google Cloud IAM grants or refuses a real call
(that is level A, gate G-08). Semantics implemented, each a documented IAM behaviour [D] or a
stated assumption [H]:

- allow-only: there are no Deny policies (no organization, ADR 0010), so a permission is held iff
  some binding grants a role containing it on a scope that contains the resource;
- scopes: a project binding covers every resource in that project; a bucket binding covers the
  bucket and its objects; a service account, Cloud Run job or Artifact Registry repository
  binding covers only that resource;
- object-name prefix conditions (`resource.name.startsWith(".../objects/<prefix>")`) hold only
  for objects whose name starts with a prefix; bucket-level checks (list) never satisfy them [H];
- a project-level custom role can only be granted inside its own project [D];
- a `firestore_database` binding is a project binding conditioned on the database name; it covers
  that database and its documents only (G-08: list and writes outside it denied / not found).
"""

from __future__ import annotations

import copy
import json
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
POLICY = ROOT / "infra" / "iam" / "policy.json"


def load(path: Path = POLICY) -> dict:
    return json.loads(path.read_text())


def clone(policy: dict) -> dict:
    return copy.deepcopy(policy)


def role_permissions(policy: dict, role: str) -> set[str] | None:
    """Permissions of a role, or None if the model does not know them."""
    if role.startswith("custom:"):
        r = policy["custom_roles"].get(role.removeprefix("custom:"))
        return None if r is None else set(r["permissions"])
    perms = policy.get("predefined_roles", {}).get(role)
    return None if perms is None or role.startswith("_") else set(perms)


def role_project(policy: dict, role: str) -> str | None:
    if role.startswith("custom:"):
        r = policy["custom_roles"].get(role.removeprefix("custom:"))
        return None if r is None else r["project"]
    return None


def scope_project(policy: dict, scope: dict) -> str | None:
    """The project a binding scope lives in."""
    t = scope["type"]
    if t == "project":
        return scope["project"]
    if t == "bucket":
        return policy["buckets"].get(scope["bucket"])
    if t == "firestore_database":
        db = policy.get("firestore_databases", {}).get(scope["database"])
        return None if db is None or db["project"] != scope["project"] else scope["project"]
    if t == "service_account":
        sa = policy["service_accounts"].get(scope["service_account"])
        return None if sa is None else sa["project"]
    if t in ("run_job", "artifact_repository", "scheduler_job"):
        return "control"
    return None


@dataclass(frozen=True)
class Decision:
    allowed: bool
    via: tuple = ()


def _covers(policy: dict, binding: dict, resource: dict) -> bool:
    s = binding["scope"]
    t = s["type"]
    if t == "project":
        return resource.get("project") == s["project"]
    if t == "bucket":
        if resource.get("type") not in ("bucket", "object") or resource.get("bucket") != s["bucket"]:
            return False
        prefixes = binding.get("prefixes")
        if prefixes is None:
            return True
        return resource["type"] == "object" and any(resource.get("name", "").startswith(p) for p in prefixes)
    if t == "firestore_database":
        # condition resource.name.startsWith("projects/<p>/databases/<db>") on a project binding:
        # covers the database and its documents, nothing else in the project [G-08 measured]
        return resource.get("project") == s["project"] and resource.get("database") == s["database"] \
            and resource.get("type") in ("firestore_database", "document")
    if t == "service_account":
        return resource.get("type") == "service_account" and resource.get("name") == s["service_account"]
    if t == "run_job":
        return resource.get("type") == "run_job" and resource.get("name") == s["job"] \
            and resource.get("project") == "control"
    if t == "artifact_repository":
        return resource.get("type") == "artifact_repository" and resource.get("name") == s["repository"]
    return False


def decide(policy: dict, member: str, permission: str, resource: dict) -> Decision:
    via = []
    for i, b in enumerate(policy["bindings"]):
        if b["member"] != member:
            continue
        perms = role_permissions(policy, b["role"]) or set()
        if permission in perms and _covers(policy, b, resource):
            via.append(i)
    return Decision(bool(via), tuple(via))


def effective_permissions(policy: dict, member: str) -> dict[str, set[str]]:
    """permission -> set of scope descriptions, for reports."""
    out: dict[str, set[str]] = {}
    for b in policy["bindings"]:
        if b["member"] != member:
            continue
        s = b["scope"]
        where = f"{s['type']}:{s.get('database') or s.get('project') or s.get('bucket') or s.get('service_account') or s.get('job') or s.get('repository')}"
        if b.get("prefixes"):
            where += f"[{','.join(b['prefixes'])}]"
        for p in role_permissions(policy, b["role"]) or ():
            out.setdefault(p, set()).add(where)
    return out
