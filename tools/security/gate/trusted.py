"""Trusted source of policy and approval records (SG4). pdr: security-relevant

Trust root: a commit of the protected branch, never the working tree. Locally the reference is the
remote-tracking `refs/remotes/origin/main` (updated only by `git fetch` from the protected
repository); in CI it is the pull request base (`HEAD^1` of the merge commit), so a pull request cannot
change the policy or the approvals that judge it. Files are read with `git show <commit>:<path>`.

Limits (stated, not solved here): a local actor who can rewrite `refs/remotes/origin/main` or the
object store can forge the trust root; the ruleset requires a pull request and the four checks but does
not prove that a human reviewed each commit. See doc 45 §6.
"""

from __future__ import annotations

import json
import re
import subprocess
from pathlib import Path

REPO = Path(__file__).resolve().parents[3]
DEFAULT_REF = "refs/remotes/origin/main"
_SHA = re.compile(r"^[0-9a-f]{40}$")
_PATH = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_./-]{0,300}$")


class TrustError(RuntimeError):
    pass


def _git(args: list[str], repo: Path, runner=subprocess.run) -> subprocess.CompletedProcess:
    return runner(["git", "-C", str(repo), *args], capture_output=True, timeout=60)


def resolve(ref: str, repo: Path = REPO, runner=subprocess.run) -> str:
    if not ref or ref.startswith("-"):
        raise TrustError("invalid reference")
    r = _git(["rev-parse", "--verify", "--quiet", f"{ref}^{{commit}}"], repo, runner)
    out = (r.stdout or b"").decode().strip()
    if r.returncode != 0 or not _SHA.match(out):
        raise TrustError("trusted reference cannot be resolved")
    return out


def read(path: str, commit: str, repo: Path = REPO, runner=subprocess.run) -> bytes:
    """Bytes of `path` at a resolved commit (never the working tree)."""
    if not _SHA.match(commit or ""):
        raise TrustError("a resolved commit id is required")
    if not _PATH.match(path) or ".." in Path(path).parts:
        raise TrustError("invalid path")
    r = _git(["show", f"{commit}:{path}"], repo, runner)
    if r.returncode != 0:
        raise TrustError("file absent at the trusted commit")
    return r.stdout


def read_json(path: str, commit: str, repo: Path = REPO, runner=subprocess.run):
    try:
        return json.loads(read(path, commit, repo, runner))
    except ValueError as e:
        raise TrustError("trusted file is not valid JSON") from e


def list_dir(path: str, commit: str, repo: Path = REPO, runner=subprocess.run) -> list[str]:
    if not _SHA.match(commit or "") or not _PATH.match(path):
        raise TrustError("invalid arguments")
    r = _git(["ls-tree", "--name-only", f"{commit}:{path}"], repo, runner)
    if r.returncode != 0:
        return []
    return sorted(x for x in r.stdout.decode().splitlines() if x)


def is_ancestor(commit: str, of: str, repo: Path = REPO, runner=subprocess.run) -> bool:
    if not (_SHA.match(commit or "") and _SHA.match(of or "")):
        return False
    return _git(["merge-base", "--is-ancestor", commit, of], repo, runner).returncode == 0
