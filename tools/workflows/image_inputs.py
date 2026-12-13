"""Decide whether the images workflow must build (A-14 §16, A-15 §8). Standard library only.

    python tools/workflows/image_inputs.py [--base REV] [--head REV]   -> prints build=true|false

The images check must be conclusive on every pull request, and a change that only looks like
documentation must never hide a change to an image input. Rules:

- Inputs (any changed path under them forces the full build): see INPUTS. They cover the images
  (Dockerfiles, step runtime, entry points), the build/SBOM/scan/gate tooling and its policy and
  pinned scanner digests (tools/images/), the pinned upstream (upstream.lock), the Python
  dependency locks (tools/requirements/), every GitHub workflow or repository setting under
  .github/, and this classifier.
- Renames and copies are listed as two paths (`--no-renames`), so moving a file out of an input
  directory still builds.
- Fail safe: when the change list cannot be computed (no merge parent, shallow history, git
  error) or is empty, the answer is build=true. Only a complete, non-empty list in which no path
  is an input yields build=false.

The workflow runs the copy of this file from the pull request's **base** commit when it exists,
so a pull request cannot weaken the classifier that judges it; a change to this file or to the
workflow itself is an input, hence always builds. Residual risk: a pull request can still edit
the workflow YAML that calls the classifier; that change builds (it is an input) and is visible in
review, and the job runs with read-only permissions and no secrets.
"""

from __future__ import annotations

import argparse
import subprocess
import sys

INPUTS = (
    "runtime/images/",
    "runtime/pdr_step/",
    "runtime/bin/",
    "tools/images/",
    "tools/requirements/",
    "tools/workflows/image_inputs.py",
    "upstream.lock",
    ".github/",
)


def is_input(path: str) -> bool:
    p = path.strip()
    return any(p == i or (i.endswith("/") and p.startswith(i)) for i in INPUTS)


def decide(paths: list[str] | None) -> tuple[bool, str]:
    """(build, reason). None = the list could not be computed."""
    if paths is None:
        return True, "change list unavailable: build (fail safe)"
    paths = [p for p in paths if p.strip()]
    if not paths:
        return True, "empty change list: build (fail safe)"
    hits = sorted(p for p in paths if is_input(p))
    if hits:
        return True, f"{len(hits)} image input(s) changed, e.g. {hits[0]}: build"
    return False, f"{len(paths)} changed path(s), none is an image input: nothing to build (conclusive success)"


def changed(base: str, head: str) -> list[str] | None:
    try:
        out = subprocess.run(["git", "diff", "--no-renames", "--name-only", "-z", base, head],
                             capture_output=True, check=True, timeout=60).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    return [p for p in out.decode("utf-8", "surrogateescape").split("\0") if p]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--base", default="HEAD^1")
    ap.add_argument("--head", default="HEAD")
    a = ap.parse_args(argv)
    build, reason = decide(changed(a.base, a.head))
    print(f"build={'true' if build else 'false'}")
    print(reason, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
