#!/usr/bin/env python3
"""Static checks of the IAM policy model (backlog 0.2-04; ADR 0003, 0007, 0010; doc 07, doc 18).

    python3 tools/iam/check_policy.py [--policy infra/iam/policy.json] [--report]

Invariants (each a guardrail of doc 07 §3–§4 or doc 18):

- G1  no basic role and no administrative predefined role is granted to anyone;
- G2  no custom role holds a forbidden permission (IAM administration, keys, token minting,
      Service Usage administration, project deletion, billing, WIF administration, scheduler
      changes, organization policy, logging sink changes);
- G3  campaign identities (deploy, run, cleanup) hold nothing in the control project except
      bucket-scoped, prefix-conditioned object roles on their allowed prefixes and list-only roles;
- G4  object write roles on the control buckets are always prefix-conditioned and never reach
      `bootstrap/` or `guardrails/`; nobody can delete (hence overwrite) evidence objects;
- G5  `iam.serviceAccounts.actAs` only for pdr-deploy, only on runtime SAs, only per SA;
- G6  GitHub trust: every environment maps to one automation SA with at least one workflow;
      every automation SA except the control SAs has exactly one environment; the watchdog and
      scheduler SAs have none;
- G7  runtime SAs hold no infrastructure create/update/delete permission;
- G8  references resolve (members, roles, buckets), every custom role is granted only inside its
      own project, every custom role is used, every predefined role is known to the simulator;
- G9  members are model service accounts or named service agents (no allUsers, no external users);
- G10 the simulated expectations hold: every `deny` is denied, every `allow` is allowed;
- G11 lease (ADR 0013, A-09): nobody holds `datastore.entities.delete` on the lease database or
      project-wide in the control project; the genesis bucket is create-only for everyone
      (no `storage.objects.delete`/`update`, which overwriting needs); campaign identities reach the
      lease database only through the holder or reader role.

Exit 1 on any finding. Level S evidence only (see tools/iam/model.py).
"""

from __future__ import annotations

import argparse
import fnmatch
import json
import sys
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from tools.iam import model  # noqa: E402

FORBIDDEN_ROLES = (
    "roles/owner", "roles/editor", "roles/viewer", "roles/iam.serviceAccountKeyAdmin",
    "roles/iam.serviceAccountTokenCreator", "roles/iam.serviceAccountAdmin", "roles/resourcemanager.*",
    "roles/iam.securityAdmin", "roles/iam.roleAdmin", "roles/iam.workloadIdentityPoolAdmin",
    "roles/serviceusage.serviceUsageAdmin", "roles/storage.admin", "roles/billing.*",
    "roles/cloudscheduler.admin", "roles/run.admin", "roles/cloudsql.admin", "roles/orgpolicy.*",
)
FORBIDDEN_PERMISSIONS = (
    "*.setIamPolicy", "iam.serviceAccountKeys.create", "iam.serviceAccountKeys.delete",
    "iam.serviceAccountKeys.upload", "iam.serviceAccountKeys.disable", "iam.serviceAccountKeys.enable",
    "storage.hmacKeys.*", "iam.serviceAccounts.getAccessToken", "iam.serviceAccounts.signBlob",
    "iam.serviceAccounts.signJwt", "iam.serviceAccounts.implicitDelegation", "iam.serviceAccounts.getOpenIdToken",
    "iam.serviceAccounts.create", "iam.serviceAccounts.delete", "iam.serviceAccounts.update",
    "iam.serviceAccounts.disable", "iam.serviceAccounts.enable", "iam.serviceAccounts.undelete",
    "iam.serviceAccounts.actAs", "iam.roles.create", "iam.roles.update", "iam.roles.delete", "iam.roles.undelete",
    "serviceusage.services.enable", "serviceusage.services.disable", "resourcemanager.projects.delete",
    "resourcemanager.projects.update", "resourcemanager.projects.move", "billing.*",
    "iam.workloadIdentityPools.create", "iam.workloadIdentityPools.update", "iam.workloadIdentityPools.delete",
    "iam.workloadIdentityPoolProviders.create", "iam.workloadIdentityPoolProviders.update",
    "iam.workloadIdentityPoolProviders.delete", "cloudscheduler.jobs.create", "cloudscheduler.jobs.update",
    "cloudscheduler.jobs.delete", "cloudscheduler.jobs.pause", "cloudscheduler.jobs.enable",
    "orgpolicy.*", "iam.denypolicies.*", "logging.sinks.create", "logging.sinks.update", "logging.sinks.delete",
    "logging.buckets.delete", "logging.buckets.update", "logging.exclusions.*",
    "artifactregistry.repositories.delete", "artifactregistry.repositories.deleteArtifacts",
    "datastore.databases.delete", "datastore.databases.update", "datastore.databases.create",
)
CAMPAIGN_IDENTITIES = ("pdr-deploy", "pdr-run", "pdr-cleanup")
# leases/ and lease-genesis/ left the state bucket with the hybrid lease (A-09); the GCS lease is a reference only
ALLOWED_CONTROL_PREFIXES = {"state": {"campaigns/", "registry/"}, "evidence": {"campaigns/"}}
PROTECTED_PREFIXES = ("bootstrap/", "guardrails/")
CONTROL_SAS = ("pdr-watchdog", "pdr-scheduler")
WRITE_OBJECT_PERMS = {"storage.objects.create", "storage.objects.delete", "storage.objects.update"}
LIST_ONLY = {"storage.objects.list", "storage.buckets.get"}
CREATE_ONLY = {"storage.objects.create", "storage.objects.get"}
CREATE_ONLY_BUCKETS = ("genesis",)
LEASE_DB_PERMS = {"datastore.entities.create", "datastore.entities.update", "datastore.entities.get",
                  "datastore.entities.list"}
RUNTIME_FORBIDDEN = ("run.jobs.create", "run.jobs.update", "run.jobs.delete", "run.services.create",
                     "run.services.update", "run.services.delete", "cloudsql.instances.create",
                     "cloudsql.instances.update", "cloudsql.instances.delete", "compute.*.create",
                     "compute.*.delete", "storage.buckets.create", "storage.buckets.delete",
                     "storage.buckets.update", "secretmanager.secrets.create", "secretmanager.secrets.delete",
                     "workflows.workflows.*")


def _match(name: str, patterns) -> bool:
    return any(fnmatch.fnmatchcase(name, p) for p in patterns)


def findings(policy: dict) -> list[str]:
    out: list[str] = []
    sas = policy["service_accounts"]
    roles = policy["custom_roles"]
    used_roles = set()

    for i, b in enumerate(policy["bindings"]):
        tag = f"binding[{i}] {b['member']} {b['role']}"
        role = b["role"]
        scope = b["scope"]
        # G9 members
        if b["member"] not in sas and not b["member"].startswith("service-agent:"):
            out.append(f"G9 {tag}: member is not a model service account or a named service agent")
        # G1
        if not role.startswith("custom:") and _match(role, FORBIDDEN_ROLES):
            out.append(f"G1 {tag}: forbidden role")
        # G8 references
        perms = model.role_permissions(policy, role)
        if perms is None:
            out.append(f"G8 {tag}: role unknown to the model (cannot be simulated)")
            perms = set()
        if role.startswith("custom:"):
            used_roles.add(role.removeprefix("custom:"))
            rp, sp = model.role_project(policy, role), model.scope_project(policy, scope)
            if sp is None:
                out.append(f"G8 {tag}: scope does not resolve to a project")
            elif rp != sp:
                out.append(f"G8 {tag}: custom role of project {rp!r} granted in project {sp!r}")
        if scope["type"] == "bucket" and scope["bucket"] not in policy["buckets"]:
            out.append(f"G8 {tag}: unknown bucket {scope['bucket']!r}")
        if scope["type"] == "service_account" and scope["service_account"] not in sas:
            out.append(f"G8 {tag}: unknown service account {scope['service_account']!r}")
        # G3 campaign identities and the control project
        sp = model.scope_project(policy, scope)
        create_only = scope["type"] == "bucket" and scope["bucket"] in CREATE_ONLY_BUCKETS and perms <= CREATE_ONLY
        if b["member"] in CAMPAIGN_IDENTITIES and sp == "control":
            if scope["type"] == "firestore_database":
                if not perms <= LEASE_DB_PERMS:
                    out.append(f"G11 {tag}: campaign identity holds {sorted(perms - LEASE_DB_PERMS)} on the lease database")
            elif scope["type"] != "bucket":
                out.append(f"G3 {tag}: campaign identity holds a non-bucket role in the control project")
            elif not perms <= LIST_ONLY and not create_only:
                allowed = ALLOWED_CONTROL_PREFIXES.get(scope["bucket"], set())
                if not b.get("prefixes"):
                    out.append(f"G3 {tag}: unconditioned object role on control bucket {scope['bucket']!r}")
                elif not set(b["prefixes"]) <= allowed:
                    out.append(f"G3 {tag}: prefixes {sorted(set(b['prefixes']) - allowed)} not allowed")
        # G4 control buckets
        if scope["type"] == "bucket" and policy["buckets"].get(scope["bucket"]) == "control":
            if scope["bucket"] in CREATE_ONLY_BUCKETS and perms & {"storage.objects.delete", "storage.objects.update"}:
                out.append(f"G11 {tag}: genesis records deletable or overwritable")
            if perms & WRITE_OBJECT_PERMS and not create_only:
                if not b.get("prefixes"):
                    out.append(f"G4 {tag}: object write role on a control bucket without a prefix condition")
                elif any(p.startswith(PROTECTED_PREFIXES) or p in ("", "/") for p in b["prefixes"]):
                    out.append(f"G4 {tag}: object write reaches a protected prefix")
            if scope["bucket"] == "evidence" and "storage.objects.delete" in perms:
                out.append(f"G4 {tag}: evidence objects deletable or overwritable")
        if sp == "control" and scope["type"] in ("project", "firestore_database") and "datastore.entities.delete" in perms:
            out.append(f"G11 {tag}: lease documents deletable")
        if scope["type"] == "firestore_database" and scope["database"] not in policy.get("firestore_databases", {}):
            out.append(f"G8 {tag}: unknown Firestore database {scope['database']!r}")
        if sp == "control" and scope["type"] == "project" and perms & WRITE_OBJECT_PERMS:
            out.append(f"G4 {tag}: project-wide object write in the control project")
        # G5 actAs
        if "iam.serviceAccounts.actAs" in perms:
            target = scope.get("service_account")
            if scope["type"] != "service_account":
                out.append(f"G5 {tag}: actAs granted above a single service account")
            elif b["member"] != "pdr-deploy" or sas.get(target, {}).get("kind") != "runtime":
                out.append(f"G5 {tag}: actAs on {target!r} by {b['member']!r} not allowed")
        # G7 runtime identities
        if sas.get(b["member"], {}).get("kind") == "runtime":
            bad = sorted(p for p in perms if _match(p, RUNTIME_FORBIDDEN))
            if bad:
                out.append(f"G7 {tag}: runtime identity holds {bad}")

    # G2 custom roles
    for name, r in roles.items():
        bad = sorted(p for p in r["permissions"] if _match(p, FORBIDDEN_PERMISSIONS))
        if bad:
            out.append(f"G2 custom role {name}: forbidden permissions {bad}")
        if r.get("project") not in policy["projects"]:
            out.append(f"G8 custom role {name}: unknown project {r.get('project')!r}")
        if name not in used_roles:
            out.append(f"G8 custom role {name}: defined but never granted")

    # G6 GitHub trust
    envs = policy["github"]["environments"]
    trusted: dict[str, list[str]] = {}
    for env, e in envs.items():
        sa = e.get("service_account")
        if sa not in sas:
            out.append(f"G6 environment {env}: unknown service account {sa!r}")
            continue
        if sas[sa]["kind"] != "automation":
            out.append(f"G6 environment {env}: trusts a {sas[sa]['kind']} service account {sa!r}")
        if not e.get("workflows") or any("/" in w or not w.endswith((".yml", ".yaml")) for w in e["workflows"]):
            out.append(f"G6 environment {env}: workflows must be bare .yml file names, at least one")
        trusted.setdefault(sa, []).append(env)
    for sa, meta in sas.items():
        if meta["kind"] == "automation" and len(trusted.get(sa, [])) != 1:
            out.append(f"G6 {sa}: trusted by {len(trusted.get(sa, []))} environments (exactly one required)")
        if sa in CONTROL_SAS and sa in trusted:
            out.append(f"G6 {sa}: control identity must have no GitHub trust")
    if policy["github"].get("ref") != "refs/heads/main":
        out.append("G6 github.ref must be refs/heads/main")

    # G10 expectations
    for member, perm, res in policy["expectations"]["deny"]:
        d = model.decide(policy, member, perm, res)
        if d.allowed:
            out.append(f"G10 expected DENY but allowed: {member} {perm} {json.dumps(res, sort_keys=True)} via {d.via}")
    for member, perm, res in policy["expectations"]["allow"]:
        if not model.decide(policy, member, perm, res).allowed:
            out.append(f"G10 expected ALLOW but denied: {member} {perm} {json.dumps(res, sort_keys=True)}")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--policy", type=Path, default=model.POLICY)
    ap.add_argument("--report", action="store_true", help="print each identity's effective permissions")
    args = ap.parse_args(argv)
    policy = model.load(args.policy)
    out = findings(policy)
    if args.report:
        for sa in policy["service_accounts"]:
            eff = model.effective_permissions(policy, sa)
            print(f"{sa}: {len(eff)} permissions")
            for p in sorted(eff):
                print(f"  {p}  {sorted(eff[p])}")
    for f in out:
        print(f, file=sys.stderr)
    exp = policy["expectations"]
    print(f"IAM policy model: {len(policy['bindings'])} bindings, {len(policy['custom_roles'])} custom roles, "
          f"{len(exp['deny'])} deny and {len(exp['allow'])} allow expectations simulated: {len(out)} finding(s)")
    return 1 if out else 0


if __name__ == "__main__":
    sys.exit(main())
