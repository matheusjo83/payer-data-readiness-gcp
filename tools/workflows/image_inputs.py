"""Decide whether the images workflow must build (A-14 §16, A-15 §8). Standard library only.

    python tools/workflows/image_inputs.py [--base REV] [--head REV]   -> prints build=true|false
    python tools/workflows/image_inputs.py --json [--base REV] [--head REV]  -> categories (A-24a-R3)

A-24a-R3 (doc 45 §9): `build=true` now means "security-relevant: the images workflow must evaluate
it"; whether anything is built is decided by the preventive security gate
(tools/security/gate/ci_images.py), never by this classifier alone. Besides the path rules below,
each changed path is classified by its **name and content in any directory** (at the head commit,
or at the base commit when deleted), so moving a file elsewhere cannot escape:
- `image_content`: under IMAGE_CONTENT, a Dockerfile/Containerfile/compose file by name, or a file
  whose first instruction is a Dockerfile `FROM`/`ARG`;
- `security`: under INPUTS or SECURITY, a lock file by name, a file carrying the marker
  `pdr: security-relevant`, or (non-documentation files) content matching EXEC_PATTERNS (container
  starts and builds, DuckDB INSTALL/LOAD, host DuckDB connections, JVM jars, FUSE mounts);
- `other`.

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
import json
import re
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


# What is copied into, or pins the content of, an image (tools/requirements/ is CI tooling: security, not image content).
IMAGE_CONTENT = ("runtime/images/", "runtime/pdr_step/", "runtime/bin/", "upstream.lock", "tools/equivalence/reference-requirements.lock")
SECURITY = ("tools/security/", "tools/workflows/", "tools/equivalence/execute.py", "tools/equivalence/pipeline.py",
            "tools/equivalence/reference_env.py", "tools/equivalence/reference.Dockerfile", "tools/equivalence/reference-requirements.lock")
MARKER = "pdr: security-relevant"
DOC_SUFFIXES = (".md", ".rst", ".html", ".svg", ".png", ".jpg", ".pdf")
_DOCKERFILE_NAME = re.compile(r"(^|/)(Dockerfile|Containerfile)([.-][^/]*)?$|\.(Dockerfile|Containerfile)$|(^|/)(docker-)?compose[^/]*\.ya?ml$", re.I)
_LOCK_NAME = re.compile(r"(\.lock|\.lock\.json|-lock\.json|requirements[^/]*\.txt)$", re.I)
_DOCKERFILE_FIRST = re.compile(r"^\s*(FROM|ARG)\s+\S+")
# One source for the execution-path tripwire: tools/security/gate/exec_paths.py imports this tuple.
EXEC_PATTERNS = (
    r"\bdocker\b[\"', ]+(run|build|buildx|compose|create|start|exec|load|pull|import)\b",
    r"\[\s*docker\s*,",
    r"self\.docker\(",
    r"\b(podman|nerdctl|buildah|buildctl|ctr|crictl)\b\s+(run|build|create|start|exec|pull)",
    r"duckdb\.connect\(",
    r"(?i:\b(force\s+)?(install|load)\s+'?(httpfs|ducklake|postgres|postgres_scanner|spatial|iceberg|delta|aws|azure|[a-z_]+_scanner)'?\s*;)",
    r"['\"](INSTALL|LOAD) ['\"]\s*\+",
    r"\bjava\b[^\n]*-jar\b",
    r"\bgcsfuse\b",
    r"docker-compose",
)
_EXEC = re.compile("|".join(f"(?:{p})" for p in EXEC_PATTERNS))


def is_dockerfile(path: str, text: str | None) -> bool:
    if _DOCKERFILE_NAME.search(path):
        return True
    if text is None or path.endswith(DOC_SUFFIXES):
        return False
    for line in text.splitlines()[:200]:
        if line.strip() and not line.lstrip().startswith("#"):
            return bool(_DOCKERFILE_FIRST.match(line))
    return False


def category(path: str, text: str | None) -> str:
    """image_content | security | other, from the path and (when available) the content."""
    p = path.strip()
    if any(p == i or (i.endswith("/") and p.startswith(i)) for i in IMAGE_CONTENT) or is_dockerfile(p, text):
        return "image_content"
    if is_input(p) or any(p == i or (i.endswith("/") and p.startswith(i)) for i in SECURITY) or _LOCK_NAME.search(p):
        return "security"
    if text is not None and (MARKER in text or (not p.endswith(DOC_SUFFIXES) and _EXEC.search(text))):
        return "security"
    return "other"


def content(rev: str, path: str, limit: int = 4 << 20) -> str | None:
    try:
        r = subprocess.run(["git", "cat-file", "blob", f"{rev}:{path}"], capture_output=True, timeout=60)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0 or len(r.stdout) > limit:
        return None
    return r.stdout.decode("utf-8", "replace")


def classify(base: str, head: str) -> dict | None:
    """Every changed path with its category (content at head, else at base). None = list unavailable."""
    paths = changed(base, head)
    if paths is None:
        return None
    out = {}
    for p in paths:
        text = content(head, p)
        if text is None:
            text = content(base, p)
        out[p] = category(p, text)
    return out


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
    ap.add_argument("--json", action="store_true", help="print the category of every changed path (A-24a-R3)")
    a = ap.parse_args(argv)
    if a.json:
        cats = classify(a.base, a.head)
        print(json.dumps({"complete": cats is not None and bool(cats), "paths": cats or {}}, sort_keys=True))
        return 0
    cats = classify(a.base, a.head)
    build, reason = decide(changed(a.base, a.head))
    if not build and cats and any(c != "other" for c in cats.values()):
        build, reason = True, "a changed path is security-relevant by name or content: evaluate"
    print(f"build={'true' if build else 'false'}")
    print(reason, file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
