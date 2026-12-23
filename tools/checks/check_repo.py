#!/usr/bin/env python3
"""Repository consistency and disclosure checks (backlog 0.1-09).

Provenance: adapted from payer-data-readiness-aws `tools/checks/check_repo.py` @
11c345adf06981a7af3a1e9c9f207067efbde64c (main, merged). MIT License, Copyright (c) 2026 Matheus
Julio de Oliveira. Changes: GCP identifier patterns (tools/security/patterns.py); files are the
tracked *and* the untracked-but-not-ignored ones, so a check before the first commit sees what
would be committed; the Amazon States Language and AWS environment rules are removed; GCP
workflow guards and a document-status rule are added.

    python3 tools/checks/check_repo.py

1. Every *.json file parses.
2. Every relative Markdown link points to a file or directory that exists.
3. No project numbers, service account e-mails, Cloud SQL connection names, Cloud Run URLs,
   tokens, keys, billing IDs or personal e-mail addresses appear (publication policy, CLAUDE.md).
4. Deployment guards: no file under `.github/workflows/` requests an OIDC token, authenticates to
   Google Cloud, or runs `terraform plan`, `apply`, `destroy` or `import`; infrastructure
   workflows live as templates outside `.github/workflows/` until their gate (doc 05). No
   Terraform backend block names a bucket or prefix (they are supplied with -backend-config).
5. Every numbered document and ADR declares a status line.

Exits non-zero on any finding. Standard library only.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from tools.security.patterns import DETECT as SENSITIVE  # noqa: E402

LINK = re.compile(r"\[[^\]]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")

# These files hold the patterns or planted test values themselves; price snapshots are verbatim
# third-party pages checked by SHA-256, not by pattern.
SELF = {"tools/checks/check_repo.py", "tests/test_check_repo.py", "tools/security/patterns.py",
        "tests/test_sanitize.py"}
# Raw CVE Program and NVD answers, bound by SHA-256 (doc 71): NVD names its sources by role address. Only the e-mail
# pattern is skipped there; every other pattern still applies.
OFFICIAL_RECORDS = "security/candidates/evidence/"
EXEMPT_PREFIXES = ("docs/evidence/v0.1.0/price-snapshots/", "docs/evidence/v0.3.0/price-snapshots/")


def repo_files() -> list[str]:
    """Tracked files plus untracked files that are not ignored."""
    out = subprocess.run(["git", "ls-files", "-z", "--cached", "--others", "--exclude-standard"],
                         cwd=ROOT, capture_output=True, text=True, check=True)
    return sorted({f for f in out.stdout.split("\0") if f and (ROOT / f).is_file()})


def check_json(files: list[str]) -> list[str]:
    errors = []
    for f in files:
        if f.endswith(".json"):
            try:
                json.loads((ROOT / f).read_text())
            except (ValueError, OSError) as exc:
                errors.append(f"{f}: invalid JSON: {exc}")
    return errors


def broken_links(path: str, text: str) -> list[str]:
    errors = []
    in_code = False
    for n, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("```"):
            in_code = not in_code
            continue
        if in_code:
            continue
        for target in LINK.findall(line):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target) or target.startswith("#"):
                continue  # external URL, mailto, or same-file anchor
            rel = target.split("#", 1)[0]
            if not (ROOT / path).parent.joinpath(rel).resolve().exists():
                errors.append(f"{path}:{n}: broken link {target!r}")
    return errors


def check_links(files: list[str]) -> list[str]:
    errors = []
    for f in files:
        if f.endswith(".md"):
            errors += broken_links(f, (ROOT / f).read_text())
    return errors


def sensitive_findings(path: str, text: str) -> list[str]:
    found = []
    for n, line in enumerate(text.splitlines(), 1):
        for label, rx in SENSITIVE.items():
            if rx.search(line):
                found.append(f"{path}:{n}: {label}")
    return found


def check_sensitive(files: list[str]) -> list[str]:
    errors = []
    for f in files:
        if f in SELF or f.startswith(EXEMPT_PREFIXES):
            continue
        try:
            text = (ROOT / f).read_text()
        except (UnicodeDecodeError, OSError):
            continue  # binary files
        errors += [e for e in sensitive_findings(f, text) if not (f.startswith(OFFICIAL_RECORDS) and e.endswith(": e-mail address"))]
        errors += spike_id_findings(f, text)
    return errors


# Temporary spike projects get random ids (pdr-<spike>-<6 hex>); a real one must never be published,
# even after deletion. Only these illustrative suffixes are allowed in public files.
SPIKE_ID = re.compile(r"\bpdr-(?:g08|s01|s02|s03)-([0-9a-f]{6})\b")
SPIKE_ID_PLACEHOLDERS = {"000000", "0f0f0f", "a1b2c3", "abc123", "ffffff"}


def spike_id_findings(path: str, text: str) -> list[str]:
    return [f"{path}:{n}: real-looking spike project id" for n, line in enumerate(text.splitlines(), 1)
            for m in SPIKE_ID.finditer(line) if m.group(1) not in SPIKE_ID_PLACEHOLDERS]


WORKFLOW_FORBIDDEN = {
    "OIDC token permission": re.compile(r"id-token\s*:\s*write"),
    "Google Cloud authentication action": re.compile(r"google-github-actions/(?:auth|setup-gcloud)"),
    "terraform plan/apply/destroy/import": re.compile(
        r"\bterraform\b[^\n#]*\s(?:plan|apply|destroy|import)\b"),
    "gcloud call": re.compile(r"(?:^|[\s;&|(])gcloud\s"),
}
BACKEND_BLOCK = re.compile(r'backend\s+"gcs"\s*\{(?P<body>[^}]*)\}', re.DOTALL)
BACKEND_FORBIDDEN = re.compile(r"^\s*(bucket|prefix|credentials|impersonate_service_account)\s*=", re.MULTILINE)


def workflow_findings(path: str, text: str) -> list[str]:
    found = []
    for n, line in enumerate(text.splitlines(), 1):
        if line.lstrip().startswith("#"):
            continue
        for label, rx in WORKFLOW_FORBIDDEN.items():
            if rx.search(line):
                found.append(f"{path}:{n}: forbidden in an active workflow: {label}")
    return found


def backend_findings(path: str, text: str) -> list[str]:
    found = []
    for m in BACKEND_BLOCK.finditer(text):
        for b in BACKEND_FORBIDDEN.finditer(m.group("body")):
            found.append(f"{path}: backend block sets {b.group(1)!r}; supply it with -backend-config")
    return found


def check_guards(files: list[str]) -> list[str]:
    errors = []
    for f in files:
        if f.startswith(".github/workflows/") and f.endswith((".yml", ".yaml")):
            errors += workflow_findings(f, (ROOT / f).read_text())
        elif f.endswith(".tf"):
            errors += backend_findings(f, (ROOT / f).read_text())
    return errors


STATUS = re.compile(r"^Status:", re.MULTILINE)
NUMBERED_DOC = re.compile(r"^docs/(?:[0-9]{2}-[a-z0-9-]+|adr/[0-9]{4}-[a-z0-9-]+)\.md$")


def check_status_lines(files: list[str]) -> list[str]:
    return [f"{f}: no 'Status:' line" for f in files
            if NUMBERED_DOC.match(f) and not STATUS.search((ROOT / f).read_text())]


def main() -> int:
    files = repo_files()
    errors = (check_json(files) + check_links(files) + check_sensitive(files) + check_guards(files)
              + check_status_lines(files))
    for e in errors:
        print(e, file=sys.stderr)
    print(f"checked {len(files)} files: {len(errors)} finding(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main())
