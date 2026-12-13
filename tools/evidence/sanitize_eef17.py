#!/usr/bin/env python3
"""EEF-17 remediation, option A (doc 37 §2; owner decision A-18, authorized by A-19).

Redacts random resource identifiers (INC-2026-12-13-01) and the public caller IP address
(INC-2026-12-13-02) in five preserved evidence files of the current tree, and writes one
SANITIZATION.json per evidence directory with, per file, the original and new SHA-256, the Git
commit that still holds the original, the rule counts and the reason.

This changes the current tree only. Git history, the v0.3.0 and v0.4.0 tags, their source
archives, forks and caches keep the original values; this script never rewrites them. No value
is printed: output carries counts and digests only. Offline; no cloud call.

    python3 tools/evidence/sanitize_eef17.py --apply --original-commit <full sha>   (once, done in A-19)
    python3 tools/evidence/sanitize_eef17.py --check                                (verification)
"""

from __future__ import annotations

import argparse
import hashlib
import ipaddress
import json
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
EVID = REPO / "docs" / "evidence"
RECORD = "SANITIZATION.json"
RECORD_SCHEMA = "pdr.sanitization/1.0"

FILES = {
    "v0.3.0/g08": ["cleanup.log", "gcloud-journal.jsonl", "iam-snapshot.json"],
    "v0.4.0/s02": ["cleanup.log", "gcloud-journal.jsonl"],
}

_UUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"

# Applied in order. Operation names first, so an operation id that has a UUID shape is labelled
# as an operation, not as a resource. Placeholders start with "<", so a second pass changes nothing.
RULES: list[tuple[str, re.Pattern, str, str]] = [
    ("operation id (project creation)", re.compile(r"(operations/create_project\.global\.)\d+"), r"\1<operation-id>",
     "numeric suffix of a project-creation operation name"),
    ("operation id (service enablement)", re.compile(r"(operations/acat\.p2-<[a-z-]+>-)" + _UUID), r"\1<operation-id>",
     "UUID suffix of a service-enablement operation name"),
    ("operation id (Cloud SQL)", re.compile(r"(kind: sql#operation\\nname: )" + _UUID), r"\1<operation-id>",
     "name field of a Cloud SQL operation printed by gcloud"),
    ("operation id", re.compile(r"(operations/)(?!<|create_project\.global\.<|acat\.p2-<)[A-Za-z0-9_\-]{16,}"), r"\1<operation-id>",
     "opaque long-running operation name (Firestore, Cloud SQL)"),
    ("resource uuid", re.compile(r"(?<![0-9A-Za-z])" + _UUID + r"(?![0-9A-Za-z])"), "<resource-uuid>",
     "random UUID-shaped resource id (budget, Firestore database uid)"),
]
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
IP_RULE = ("caller ip", "<caller-ip>", "globally routable IPv4 address (audit-log callerIp); private, reserved and version-like strings kept")
REASON = ("EEF-17 (doc 37 section 2, option A): incidents INC-2026-12-13-01 (resource identifiers, low) and INC-2026-12-13-02 "
          "(caller IP, low to moderate), doc 31; owner decision A-18, implementation authorized by A-19")
SCOPE_NOTE = ("current tree only: Git history, tags v0.3.0 and v0.4.0, their source archives, forks and caches keep the original "
              "values; history is not rewritten. Measured fields (timestamps, durations, return codes, statuses, counts) are unchanged")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _global_ip(m: re.Match) -> bool:
    try:
        return ipaddress.ip_address(m.group(1)).is_global
    except ValueError:
        return False


def sanitize_text(text: str) -> tuple[str, Counter]:
    counts: Counter = Counter()
    for name, rx, repl, _ in RULES:
        text, n = rx.subn(repl, text)
        if n:
            counts[name] += n

    def ip(m: re.Match) -> str:
        if _global_ip(m):
            counts[IP_RULE[0]] += 1
            return IP_RULE[1]
        return m.group(0)
    text = _IPV4.sub(ip, text)
    return text, counts


def residual_findings(text: str) -> Counter:
    """Counts of values the rules would still change (zero after sanitization)."""
    return sanitize_text(text)[1]


def _git_show(commit: str, rel: str) -> bytes | None:
    try:
        return subprocess.run(["git", "-C", str(REPO), "show", f"{commit}:{rel}"], check=True, capture_output=True).stdout
    except (subprocess.CalledProcessError, FileNotFoundError):
        return None


def _rules_doc() -> list[dict]:
    out = [{"rule": n, "placeholder": r.replace("\\1", ""), "applies_to": d} for n, _, r, d in RULES]
    out.append({"rule": IP_RULE[0], "placeholder": IP_RULE[1], "applies_to": IP_RULE[2]})
    return out


def apply(original_commit: str) -> int:
    for d, names in FILES.items():
        entries = []
        for name in names:
            p = EVID / d / name
            rel = p.relative_to(REPO).as_posix()
            orig = _git_show(original_commit, rel)
            if orig is None or orig != p.read_bytes():
                print(f"{rel}: working file is not the original at {original_commit[:12]}; refusing", file=sys.stderr)
                return 1
            new, counts = sanitize_text(orig.decode())
            if not counts:
                print(f"{rel}: nothing to redact; refusing", file=sys.stderr)
                return 1
            nb = new.encode()
            changed = sum(a != b for a, b in zip(orig.decode().splitlines(), new.splitlines()))
            p.write_bytes(nb)
            entries.append({"path": rel, "original_sha256": _sha(orig), "sanitized_sha256": _sha(nb), "original_commit": original_commit,
                            "lines_total": len(new.splitlines()), "lines_changed": changed,
                            "replacements": dict(sorted(counts.items()))})
            print(f"{rel}: {sum(counts.values())} replacements on {changed} lines")
        rec = {"schema": RECORD_SCHEMA, "item": "EEF-17", "authorization": "A-19", "decision": "A-18 option A",
               "reason": REASON, "scope": SCOPE_NOTE, "tool": "tools/evidence/sanitize_eef17.py",
               "rules": _rules_doc(), "files": entries,
               "verification": "python3 tools/evidence/sanitize_eef17.py --check; git show <original_commit>:<path> | sha256sum gives original_sha256"}
        (EVID / d / RECORD).write_text(json.dumps(rec, indent=1, sort_keys=True) + "\n")
    return 0


def load_records() -> dict[str, dict]:
    return {d: json.loads((EVID / d / RECORD).read_text()) for d in FILES if (EVID / d / RECORD).is_file()}


def check() -> list[str]:
    errs = []
    recs = load_records()
    for d, names in FILES.items():
        rec = recs.get(d)
        if rec is None:
            errs.append(f"{d}: no {RECORD}")
            continue
        listed = {e["path"]: e for e in rec["files"]}
        for name in names:
            p = EVID / d / name
            rel = p.relative_to(REPO).as_posix()
            e = listed.get(rel)
            if e is None:
                errs.append(f"{rel}: not in {RECORD}")
                continue
            b = p.read_bytes()
            if _sha(b) != e["sanitized_sha256"]:
                errs.append(f"{rel}: SHA-256 differs from the record")
            left = residual_findings(b.decode())
            if left:
                errs.append(f"{rel}: values still match the rules {dict(left)}")
            orig = _git_show(e["original_commit"], rel)
            if orig is not None:   # absent in a shallow clone: the record and residual checks still apply
                if _sha(orig) != e["original_sha256"]:
                    errs.append(f"{rel}: original at {e['original_commit'][:12]} differs from the record")
                elif sanitize_text(orig.decode())[0].encode() != b:
                    errs.append(f"{rel}: the current file is not the rule output of the original")
    return errs


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--apply", action="store_true")
    g.add_argument("--check", action="store_true")
    ap.add_argument("--original-commit")
    a = ap.parse_args(argv)
    if a.apply:
        if not a.original_commit or not re.fullmatch(r"[0-9a-f]{40}", a.original_commit):
            ap.error("--apply needs --original-commit <full 40-hex SHA>")
        return apply(a.original_commit)
    errs = check()
    for e in errs:
        print(e, file=sys.stderr)
    print("EEF-17 sanitization: " + ("FAILED" if errs else "ok"))
    return 1 if errs else 0


if __name__ == "__main__":
    sys.exit(main())
