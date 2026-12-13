#!/usr/bin/env python3
"""The 16-point release check of A-11 §12, re-runnable on the final head of a release PR.

Read-only: local checks, git, and GitHub reads through `gh` (runs, branch protection). It never
merges, tags, publishes or changes a setting. Items that need judgement are reported as
"manual" with what to look at; they are never marked passed by this script.

    check16.py --base origin/main [--s01-python PATH] [--json out.json]

Exit 0 only if every automated item passed and none failed.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
PY = sys.executable

# patterns that must not appear in added lines or commit messages (placeholders are allowed)
LEAKS = [
    ("access token", re.compile(r"ya29\.[A-Za-z0-9_-]{10,}")),
    ("JWT", re.compile(r"eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}")),
    ("AWS key id", re.compile(r"AKIA[0-9A-Z]{16}")),
    ("private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY")),
    ("service account e-mail", re.compile(r"[a-z0-9-]+@(?!<)[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam\.gserviceaccount\.com")),
    ("billing account", re.compile(r"\b[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}\b")),
]
PLACEHOLDER_BILLING = "-".join(["0" * 6] * 3)
SPIKE_ID = re.compile(r"\bpdr-(?:s0[0-9]|g08)-[0-9a-f]{6}\b")
SPIKE_PLACEHOLDERS = {"pdr-s01-abc123", "pdr-s01-0f0f0f", "pdr-s02-0f0f0f", "pdr-g08-0f0f0f"}


def sh(args: list[str], env: dict | None = None, timeout: int = 900) -> subprocess.CompletedProcess:
    return subprocess.run(args, cwd=ROOT, capture_output=True, text=True, env=env, timeout=timeout)


def leaks_in(text: str) -> list[str]:
    found = []
    for name, rx in LEAKS:
        for m in rx.findall(text):
            if name == "billing account" and m == PLACEHOLDER_BILLING:
                continue
            if name == "service account e-mail" and re.search(r"@(pdr-s0[0-9]-0f0f0f|example)", m):
                continue
            found.append(name)
    for m in SPIKE_ID.findall(text):
        if m not in SPIKE_PLACEHOLDERS:
            found.append("real-looking spike project id")
    return sorted(set(found))


NEEDED_RULES = {"deletion", "non_fast_forward", "pull_request", "required_status_checks"}


def evaluate_rulesets(rulesets: list[dict]) -> tuple[str, str]:
    """Rulesets (with rules and bypass actors) that target main. The classic branch-protection
    API reports "not protected" for a branch covered only by a ruleset (found 2026-12-13)."""
    active = [r for r in rulesets if r.get("enforcement") == "active" and r.get("target") == "branch"
              and any(x in ("refs/heads/main", "~DEFAULT_BRANCH", "~ALL")
                      for x in (r.get("conditions") or {}).get("ref_name", {}).get("include", []))]
    if not active:
        return "fail", "no active ruleset on main"
    types = {rule["type"] for r in active for rule in r.get("rules", [])}
    bypass = [b for r in active for b in r.get("bypass_actors") or []]
    checks = sorted({c["context"] for r in active for rule in r.get("rules", []) if rule["type"] == "required_status_checks"
                     for c in rule["parameters"]["required_status_checks"]})
    missing = sorted(NEEDED_RULES - types)
    ok = not missing and not bypass
    return ("pass" if ok else "fail",
            f"rulesets {[r.get('name') for r in active]}; rules {sorted(types)}; missing {missing or 'none'}; "
            f"bypass actors {len(bypass)}; required checks {checks}")


def main_protection() -> dict:
    r = sh(["gh", "api", "repos/{owner}/{repo}/rulesets", "--jq", "[.[].id]"])
    if r.returncode != 0:
        return item(14, "main protection", "fail", "rulesets not readable")
    full = []
    for rid in json.loads(r.stdout or "[]"):
        x = sh(["gh", "api", f"repos/{{owner}}/{{repo}}/rulesets/{rid}"])
        if x.returncode == 0:
            full.append(json.loads(x.stdout))
    status, detail = evaluate_rulesets(full)
    classic = sh(["gh", "api", "repos/{owner}/{repo}/branches/main/protection"]).returncode == 0
    return item(14, "main protection", status, detail + f"; classic branch protection {'on' if classic else 'off'}")


def item(n: int, name: str, status: str, detail: str = "") -> dict:
    return {"n": n, "item": name, "status": status, "detail": detail}


def tool(n: int, name: str, args: list[str], env: dict | None = None) -> dict:
    r = sh([PY, *args], env=env)
    last = (r.stdout.strip().splitlines() or [""])[-1]
    return item(n, name, "pass" if r.returncode == 0 else "fail", last[:200])


def run(base: str, s01_python: str | None) -> list[dict]:
    head = sh(["git", "rev-parse", "HEAD"]).stdout.strip()
    out = []
    commits = sh(["git", "log", "--format=%h %s", f"{base}..HEAD"]).stdout.strip().splitlines()
    out.append(item(1, "review all commits", "manual", f"{len(commits)} commits in {base}..HEAD: " + "; ".join(c[:60] for c in commits)))

    merges = sh(["git", "log", "--merges", "--format=%h", f"{base}..HEAD"]).stdout.split()
    msgs = sh(["git", "log", "--format=%B", f"{base}..HEAD"]).stdout
    bad = leaks_in(msgs)
    out.append(item(2, "publishable history", "pass" if not merges and not bad else "fail",
                    f"merge commits {len(merges)}; findings in messages: {bad or 'none'}"))

    out.append(tool(3, "check_repo", ["tools/checks/check_repo.py"]))

    added = "\n".join(line[1:] for line in sh(["git", "diff", f"{base}..HEAD"]).stdout.splitlines()
                      if line.startswith("+") and not line.startswith("+++"))
    bad = leaks_in(added)
    out.append(item(4, "secrets (added lines)", "pass" if not bad else "fail", f"findings: {bad or 'none'}"))

    ev = ROOT / "docs/evidence/v0.4.0/hapi/regression"
    out.append(item(5, "regression", "manual" if ev.is_dir() else "fail",
                    "doc 33 §6.5 and docs/evidence/v0.4.0/hapi/regression/" if ev.is_dir() else "evidence missing"))

    if s01_python:
        env = dict(os.environ, PDR_S01_PYTHON=s01_python)
        r = sh([PY, "-m", "unittest", "discover", "-s", "tests"], env=env)
        tail = r.stderr.strip().splitlines()[-1] if r.stderr.strip() else ""
        ok = r.returncode == 0 and "skipped" not in tail
        out.append(item(6, "tests with DuckDB 1.5.6 (no skips)", "pass" if ok else "fail", tail))
    else:
        out.append(item(6, "tests with DuckDB 1.5.6 (no skips)", "fail", "--s01-python not given"))

    for n, wf in ((7, "ci"), (8, "images")):
        r = sh(["gh", "run", "list", "--workflow", f"{wf}.yml", "--commit", head, "--json", "status,conclusion",
                "--limit", "5"])
        runs = json.loads(r.stdout or "[]") if r.returncode == 0 else []
        ok = any(x.get("conclusion") == "success" for x in runs)
        if wf == "images" and not runs:
            changed = sh(["git", "diff", "--name-only", f"{base}..HEAD"]).stdout.split()
            image_paths = ("runtime/images/", "runtime/pdr_step/", "runtime/bin/", "tools/images/", "upstream.lock",
                           ".github/workflows/images.yml")
            needed = any(c.startswith(image_paths) for c in changed)
            out.append(item(n, "images CI", "fail" if needed else "pass",
                            "no run on HEAD although image inputs changed (it runs on pull_request)" if needed
                            else "no image input changed"))
            continue
        out.append(item(n, f"{wf} CI on HEAD", "pass" if ok else "fail",
                        f"runs on {head[:7]}: {[x.get('conclusion') or x.get('status') for x in runs]}"))

    sboms = sorted(p.name for p in (ROOT / "docs/evidence/v0.4.0/hapi").glob("*.spdx.json.gz"))
    out.append(item(9, "SBOMs", "pass" if len(sboms) >= 3 else "fail", ", ".join(sboms)))
    prov = tool(10, "provenance", ["tools/checks/check_provenance.py"])
    out.append(prov)
    out.append(dict(prov, n=11, item="licences (same tool)"))
    out.append(item(12, "docs", "manual", "doc 33, HANDOFF, WORK_LOG, release notes draft"))
    pending = sh(["git", "grep", "-c", r"\[P\]", "HEAD", "--", "docs/33-a11-reviews-and-plans.md"]).stdout.strip()
    out.append(item(13, "evidence", "manual", f"pending markers in doc 33: {pending.split(':')[-1] if pending else 0}"))

    out.append(main_protection())

    ps = sh(["docker", "ps", "-a", "--format", "{{.Names}}\t{{.Status}}"])
    names = ps.stdout.splitlines() if ps.returncode == 0 else []
    ours = [n for n in names if n.startswith(("pdrbench-", "pdrs02-"))]
    third_running = [n for n in names if n.startswith("payer-") and "\tUp" in n]
    out.append(item(15, "no third-party changes", "pass" if not ours and not third_running else "fail",
                    f"pdrbench/pdrs02 residue {len(ours)}; payer-* running {len(third_running)} "
                    "(the AWS repository is out of scope and not read)"))

    gates = [tool(16, "terraform", ["tools/checks/check_terraform.py"]), tool(16, "workflows", ["tools/checks/check_workflows.py"]),
             tool(16, "iam", ["tools/iam/check_policy.py"])]
    ok = all(g["status"] == "pass" for g in gates)
    out.append(item(16, "authorization gates preserved", "pass" if ok else "fail",
                    "; ".join(f"{g['item']}: {g['detail']}" for g in gates) + "; GCP-gated items stay blocked (HANDOFF)"))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="origin/main")
    ap.add_argument("--s01-python")
    ap.add_argument("--json")
    a = ap.parse_args(argv)
    res = run(a.base, a.s01_python)
    for r in res:
        print(f"{r['n']:>2} {r['status']:<6} {r['item']}: {r['detail']}")
    if a.json:
        Path(a.json).write_text(json.dumps(res, indent=1) + "\n")
    return 1 if any(r["status"] == "fail" for r in res) else 0


if __name__ == "__main__":
    raise SystemExit(main())
