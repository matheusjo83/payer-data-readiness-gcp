"""Pinned identity of the code that produces the evidence (GATE-PIN; doc 80). pdr: security-relevant

The anchor pins the verifier bundle (`verifier.BUNDLE_FILES`). This file is in the bundle and pins everything else a candidate run
loads: 14 modules, and the workflow that starts them. So the anchor covers all of it, with no new field in the anchor.

Order in `.github/workflows/candidate.yml`, in both jobs, before any other repository code:
1. a few lines written in the workflow itself hash the bundle and compare it with the anchor's `verifier_pin`. No repository code runs;
2. `/usr/bin/python3 -I -S -B tools/security/gate/producers.py`: this file, now known to be the pinned one, runs alone (standard library
   only, the repository is not in `sys.path`) and compares the files below;
3. only then `candidate_run.py`, which repeats both comparisons before the pipeline. SG4 repeats them before the execution.

Changing a pinned file needs its new hash here, which changes the bundle, which needs a new anchor sequence.
"""

from __future__ import annotations

import hashlib
import os
import sys
from pathlib import Path

WORKFLOW = ".github/workflows/candidate.yml"
PRODUCERS = {
    WORKFLOW: "dea20038cf750f4e7178cfb4222685940682934c591b3e859e58c9fdf7e4c8cf",
    "tools/security/evidence_sanitizer.py": "448e1da153c56f6a07c598b838c86fe414f9df3de72a89a2bd4b6d03886e8de6",
    "tools/security/gate/build_pipeline.py": "744803eb8c26dd95e7747d499394ae21ba04fdfe52ae22ad7b20cbff647b7f3a",
    "tools/security/gate/candidate_run.py": "9bd8de7e101af646f99030525c30f67b8ad11f01a8111d7a147b9d15e365d812",
    "tools/security/gate/container_run.py": "42538e58263a1d90e39ca6c1e8c97888303cd71378fb2129f65340a3069efc10",
    "tools/security/gate/guard.py": "aa5cb0b906f1bf2343dafcf3551faab305053aa899bb966f2ac7f21631b681e7",
    "tools/security/gate/metrics.py": "3e9e5994a37cf759e87574b39080d07dc3160531e2836ee75c58a1129b03793b",
    "tools/security/gate/runner_trust.py": "693c6b6d754d35d6f33f6966e75b8470407e04c930c1fc094914915c68e934f2",
    "tools/security/gate/sg0_acquire.py": "e1a57b840db20883bc864552d0df64d217b77ca2909dd24925fcb02e428a3691",
    "tools/security/gate/sg1_inspect.py": "0bcc2e3180ccd303a1075b4d87082f21f89b248d0e2dd556e1ebca0bc91b6c85",
    "tools/security/gate/sg2_build.py": "32d40858701ba3071b721ac0d0c534f15ca0f131ee48c8c3afca0f3b00c9a925",
    "tools/security/gate/sg3_image.py": "acd42ba6092428a8c58fd6df97928e6c720ee11b3aabebd9727f3fff7ef8bfb6",
    "tools/security/gate/supplementary.py": "76e5f76d110b69048f2e20a9f729c8af1ef672c9a15b6d24c21b069f68dcaed6",
    "tools/security/gate/unknown_severity.py": "cc3874ee8a0e6870becaaf37b246622692aa61ae907692f622a622fa4a14aa8f",
    "tools/security/patterns.py": "22a2abb7b20530b06e35134755f9d069d8c4fe74632f39cb151466dd0f1b1b0a",
}
_PACKAGES = ("tools", "tools/security", "tools/security/gate")
_ROOT_PACKAGES = ("tools", "eef")  # `eef` is never imported by the gate; any other package at the root is refused
_COMPILED = (".so", ".pyc", ".pyd")


def _state(root: Path, name: str) -> str | None:
    """None when the file is the pinned one."""
    p = root / name
    if not os.path.lexists(p):
        return "producer_absent"
    if not p.is_file() or os.path.realpath(p) != os.path.join(os.path.realpath(root), name):  # a link, here or in a parent
        return "producer_divergent"
    return None if hashlib.sha256(p.read_bytes()).hexdigest() == PRODUCERS[name] else "producer_divergent"


def _shadows(root: Path, fresh: bool) -> list[str]:
    """Entries Python would import instead of a pinned file, or of the standard library, once the repository is in `sys.path`."""
    out = [e.name for e in root.iterdir() if e.name.endswith((".py", *_COMPILED)) or (e.name not in _ROOT_PACKAGES and any(e.glob("__init__.*")))]
    for pkg in _PACKAGES:
        if not (root / pkg).is_dir():
            continue  # its files are reported as absent
        entries = {e.name: e for e in (root / pkg).iterdir()}
        out += [f"{pkg}/{n}" for n, e in entries.items() if e.is_symlink() or n.endswith(_COMPILED) or (f"{n}.py" in entries and not e.is_file())
                or (fresh and n == "__pycache__")]
    return sorted(out)


def check(root: Path | str, *, fresh: bool = False) -> list[tuple[str, str]]:
    """(code, path) of every divergence; empty when all is as pinned. `fresh`: a new checkout, where no bytecode may exist yet."""
    r = Path(root)
    out = [(s, n) for n in sorted(PRODUCERS) if (s := _state(r, n))]
    return out + [("producer_shadowed", n) for n in _shadows(r, fresh)]


def main() -> int:
    # The place this was started from. Resolving a link here would check an intact copy elsewhere instead of the files that will run.
    bad = check(Path(os.path.abspath(__file__)).parents[3], fresh=True)
    for code, name in bad:
        print(f"refused: {code}: {name}", file=sys.stderr)
    if not bad:
        print(f"gate: {len(PRODUCERS)} pinned files as the anchor requires")
    return 2 if bad else 0


if __name__ == "__main__":
    raise SystemExit(main())
