#!/usr/bin/env python3
"""Terraform security policy check (backlog 0.2-05; ADR 0006, 0007, 0010; doc 18).

    python3 tools/checks/check_terraform.py

Textual rules over every *.tf file under infra/terraform (comments ignored). They complement the
`terraform test` assertions: tests check what the configuration produces, these rules refuse
constructs that must never appear anywhere, even in code no test exercises.

- T1 forbidden resource types: service account keys, HMAC keys, authoritative IAM policies and
  bindings, organization and folder resources, Cloud NAT, billing account IAM;
- T2 forbidden members and roles: allUsers, allAuthenticatedUsers, user:/group:/domain: members,
  basic roles (owner, editor, viewer) in a grant;
- T3 region: any region or zone literal other than us-central1 (Q-02);
- T4 Cloud SQL: `ipv4_enabled` is never true; Cloud Run egress is never ALL_TRAFFIC; ingress is
  never INGRESS_TRAFFIC_ALL;
- T5 images: never by tag in Terraform (no `:latest`, no tag without digest in a literal);
- T6 versions: every `required_version` and provider `version` is an exact pin (`= x.y.z`);
- T7 backends: only `gcs`, never with values (they come from -backend-config);
- T8 provider credentials: no `credentials`, `access_token` or key file in provider blocks.

Exit 1 on any finding. Standard library only.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TF_DIR = ROOT / "infra" / "terraform"

FORBIDDEN_TYPES = re.compile(
    r'^\s*(?:resource|data)\s+"(google_service_account_key|google_storage_hmac_key|'
    r'google_project_iam_policy|google_project_iam_binding|google_[a-z0-9_]+_iam_policy|google_[a-z0-9_]+_iam_binding|'
    r'google_organization_[a-z0-9_]+|google_folder[a-z0-9_]*|google_compute_router_nat|google_billing_account_iam_[a-z]+|'
    r'google_iam_deny_policy|google_org_policy_[a-z_]+)"', re.MULTILINE)
FORBIDDEN_MEMBER = re.compile(r'"(?:allUsers|allAuthenticatedUsers|user:[^"]*|group:[^"]*|domain:[^"]*)"')
BASIC_ROLE = re.compile(r'role\s*=\s*"roles/(?:owner|editor|viewer)"')
REGION_LITERAL = re.compile(r'"((?:us|europe|asia|australia|northamerica|southamerica|me|africa)-[a-z]+[0-9])(-[a-z])?"')
SQL_PUBLIC = re.compile(r"ipv4_enabled\s*=\s*true")
EGRESS_ALL = re.compile(r'egress\s*=\s*"ALL_TRAFFIC"')
INGRESS_ALL = re.compile(r'ingress\s*=\s*"INGRESS_TRAFFIC_ALL"')
IMAGE_TAG = re.compile(r'image\s*=\s*"[^"$@]+:[A-Za-z0-9._-]+"')
REQUIRED_VERSION = re.compile(r'required_version\s*=\s*"([^"]*)"')
PROVIDER_VERSION = re.compile(r'source\s*=\s*"[a-z0-9-]+/[a-z0-9-]+"\s*\n\s*version\s*=\s*"([^"]*)"')
EXACT = re.compile(r"^= \d+\.\d+\.\d+$")
BACKEND = re.compile(r'backend\s+"([a-z0-9_]+)"\s*\{([^}]*)\}', re.DOTALL)
PROVIDER_BLOCK = re.compile(r'provider\s+"google(?:-beta)?"\s*\{([^}]*)\}', re.DOTALL)
PROVIDER_CRED = re.compile(r"^\s*(credentials|access_token|impersonate_service_account_delegates)\s*=", re.MULTILINE)


def strip_comments(text: str) -> str:
    out = []
    for line in text.splitlines():
        if line.lstrip().startswith(("#", "//")):
            out.append("")
            continue
        out.append(re.split(r'\s(?:#|//)(?=(?:[^"]*"[^"]*")*[^"]*$)', line, maxsplit=1)[0])
    return "\n".join(out)


def findings_for(path: str, raw: str) -> list[str]:
    text = strip_comments(raw)
    out = []

    def at(m) -> int:
        return text.count("\n", 0, m.start()) + 1

    for m in FORBIDDEN_TYPES.finditer(text):
        out.append(f"{path}:{at(m)}: T1 forbidden resource type {m.group(1)}")
    for m in FORBIDDEN_MEMBER.finditer(text):
        out.append(f"{path}:{at(m)}: T2 forbidden member {m.group(0)}")
    for m in BASIC_ROLE.finditer(text):
        if "google_project_iam_member_remove" not in text[max(0, m.start() - 400):m.start()]:
            out.append(f"{path}:{at(m)}: T2 basic role granted")
    for m in REGION_LITERAL.finditer(text):
        if m.group(1) != "us-central1":
            out.append(f"{path}:{at(m)}: T3 region literal {m.group(0)} (only us-central1, Q-02)")
    for rx, label in ((SQL_PUBLIC, "T4 Cloud SQL public IPv4"), (EGRESS_ALL, "T4 Cloud Run egress ALL_TRAFFIC"),
                      (INGRESS_ALL, "T4 Cloud Run public ingress"), (IMAGE_TAG, "T5 image by tag")):
        for m in rx.finditer(text):
            out.append(f"{path}:{at(m)}: {label}")
    for m in REQUIRED_VERSION.finditer(text):
        if not EXACT.match(m.group(1)):
            out.append(f"{path}:{at(m)}: T6 required_version not an exact pin: {m.group(1)!r}")
    for m in PROVIDER_VERSION.finditer(text):
        if not EXACT.match(m.group(1)):
            out.append(f"{path}:{at(m)}: T6 provider version not an exact pin: {m.group(1)!r}")
    for m in BACKEND.finditer(text):
        if m.group(1) != "gcs":
            out.append(f"{path}:{at(m)}: T7 backend {m.group(1)!r} (only gcs)")
        elif m.group(2).strip():
            out.append(f"{path}:{at(m)}: T7 backend with values (use -backend-config)")
    for m in PROVIDER_BLOCK.finditer(text):
        for c in PROVIDER_CRED.finditer(m.group(1)):
            out.append(f"{path}:{at(m)}: T8 provider sets {c.group(1)}")
    return out


def main() -> int:
    files = sorted(p for p in TF_DIR.rglob("*.tf") if ".terraform" not in p.parts)
    out = []
    for p in files:
        out += findings_for(str(p.relative_to(ROOT)), p.read_text())
    for f in out:
        print(f, file=sys.stderr)
    print(f"terraform policy: {len(files)} files, {len(out)} finding(s)")
    return 1 if out else 0


if __name__ == "__main__":
    sys.exit(main())
