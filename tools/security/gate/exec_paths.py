"""Execution-path inventory check (A-24a-R3 §11; doc 45 §7). pdr: security-relevant

    python3 -m tools.security.gate.exec_paths        -> exit 1 on any unclassified path or missing guard

Tripwire, not proof: every tracked file (git ls-files, any directory) whose content matches the
classifier's EXEC_PATTERNS must be listed in exec_paths.json, and every `gated` or `blocked` entry must
still contain its guard call. Files under docs/, dist/ and eef/ and documentation suffixes are prose.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.workflows.image_inputs import DOC_SUFFIXES, EXEC_PATTERNS  # noqa: E402

INVENTORY = Path(__file__).with_name("exec_paths.json")
PROSE = ("docs/", "dist/", "eef/")
_EXEC = re.compile("|".join(f"(?:{p})" for p in EXEC_PATTERNS))
TREATMENTS = {"gated", "blocked", "constrained", "data", "test-double", "opt-in-test", "not-covered"}


def tracked(root: Path = ROOT) -> list[str]:
    out = subprocess.run(["git", "-C", str(root), "ls-files", "-z"], capture_output=True, check=True, timeout=60).stdout
    return [p for p in out.decode().split("\0") if p]


def hits(files: dict[str, str]) -> list[str]:
    return sorted(p for p, t in files.items() if not p.startswith(PROSE) and not p.endswith(DOC_SUFFIXES) and _EXEC.search(t))


def check(files: dict[str, str], inventory: dict) -> list[str]:
    errs = []
    listed = {e["file"]: e for e in inventory["paths"]}
    for e in inventory["paths"]:
        if e["treatment"] not in TREATMENTS:
            errs.append(f"{e['file']}: unknown treatment")
        if e["treatment"] in ("gated", "blocked"):
            text = files.get(e["file"])
            if text is None:
                errs.append(f"{e['file']}: listed but absent")
                continue
            for g in [e.get("guard"), *e.get("also", [])]:
                if not g or g not in text:
                    errs.append(f"{e['file']}: guard call missing ({g})")
    for p in hits(files):
        if p not in listed:
            errs.append(f"{p}: execution pattern in an unclassified file")
    return errs


def load_tree(root: Path = ROOT) -> dict[str, str]:
    out = {}
    for p in tracked(root):
        f = root / p
        if f.is_file() and not f.is_symlink() and f.stat().st_size <= 4 << 20:
            out[p] = f.read_bytes().decode("utf-8", "replace")
    return out


def main() -> int:
    errs = check(load_tree(), json.loads(INVENTORY.read_text()))
    for e in errs:
        print(e)
    print(f"execution-path inventory: {'OK' if not errs else f'{len(errs)} finding(s)'}")
    return 1 if errs else 0


if __name__ == "__main__":
    raise SystemExit(main())
