"""Content-integrity check of the S-02 protected set (A24A-SIGN.1.2, backlog B5).

Two distinct checks:

- ``verify`` (mandatory): compares the files tracked by git under the protected scope with a
  committed SHA-256 manifest. It needs the index only (``git ls-files``), never history, so it runs
  in full in a shallow CI checkout. Every problem is an error; nothing here can become a skip.
- ``pre_gate_diff`` (complementary): when the pre-gate commit is present in the local history, the
  exact changed lines of the one authorized change are compared with the pinned list. Without that
  commit it reports ``not_applicable``; the mandatory check is not affected.

Limits (doc 46 §11): the manifest is not an independent signature. A pull request can change the
manifest and the protected files together; such a change needs explicit review. Untracked and
ignored files are outside the check (it covers what git would commit and what CI checks out).
"""

from __future__ import annotations

import hashlib
import os
import re
import stat
import subprocess
from pathlib import Path

SCOPE = ("tools/s02", "docs/evidence/v0.3.0", "docs/evidence/v0.4.0", "eef/core", "eef/contracts",
         "eef/templates", "eef/conformance", "dist/eef")
MANIFEST = "tests/fixtures/s02_protected.sha256"
MAX_MANIFEST_BYTES = 1 << 20
REGULAR_MODES = {"100644", "100755"}
_LINE = re.compile(r"([0-9a-f]{64})  (\S(?:.*\S)?)")
_SEGMENT = re.compile(r"[A-Za-z0-9._+@-]+")
NOT_APPLICABLE = "not_applicable"


class ManifestError(Exception):
    """The manifest is absent or not in the strict format (fail-closed)."""


def _path_problem(path: str, scope) -> str | None:
    parts = path.split("/")
    if path.startswith("/") or "\\" in path or any(p in ("", ".", "..") for p in parts):
        return "not a normalized relative path"
    if not all(_SEGMENT.fullmatch(p) for p in parts):
        return "unexpected characters in path"
    if not any(path.startswith(s + "/") for s in scope):
        return "outside the protected scope"
    return None


def parse_manifest(data: bytes, scope=SCOPE) -> dict[str, str]:
    """Strict parse: ASCII, LF-terminated ``<sha256>  <path>`` lines, sorted by path, no duplicates."""
    if len(data) > MAX_MANIFEST_BYTES:
        raise ManifestError("manifest larger than the size limit")
    if not data:
        raise ManifestError("manifest is empty")
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        raise ManifestError("manifest is not ASCII") from None
    if "\r" in text or not text.endswith("\n"):
        raise ManifestError("manifest must use LF line endings and end with a newline")
    entries: dict[str, str] = {}
    previous = None
    for n, line in enumerate(text[:-1].split("\n"), 1):
        m = _LINE.fullmatch(line)
        if not m:
            raise ManifestError(f"line {n}: not '<64 lowercase hex>  <path>'")
        digest, path = m.groups()
        problem = _path_problem(path, scope)
        if problem:
            raise ManifestError(f"line {n}: {path!r}: {problem}")
        if path in entries:
            raise ManifestError(f"line {n}: duplicate entry {path!r}")
        if previous is not None and path < previous:
            raise ManifestError(f"line {n}: {path!r} is not in sorted order")
        entries[path] = digest
        previous = path
    return entries


def tracked(root: Path, scope=SCOPE) -> dict[str, str]:
    """Paths and git modes of the index entries under the scope. Fails if git cannot answer."""
    r = subprocess.run(["git", "-c", "core.quotePath=false", "ls-files", "-s", "-z", "--", *scope],
                       cwd=root, capture_output=True)
    if r.returncode != 0:
        raise RuntimeError("git ls-files failed: the tracked set cannot be established")
    out: dict[str, str] = {}
    for rec in r.stdout.decode("utf-8", "surrogateescape").split("\0"):
        if rec:
            meta, path = rec.split("\t", 1)
            out[path] = meta.split()[0]
    return out


def _file_sha256(path: Path) -> str:
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError("not a regular file")
        h = hashlib.sha256()
        while chunk := os.read(fd, 1 << 20):
            h.update(chunk)
        return h.hexdigest()
    finally:
        os.close(fd)


def verify(root: Path, manifest: str = MANIFEST, scope=SCOPE) -> list[str]:
    """Mandatory check. Returns the errors (empty when the protected set matches the manifest).

    Messages name paths and hash prefixes only, never file content.
    """
    root = Path(root)
    try:
        expected = parse_manifest((root / manifest).read_bytes(), scope)
    except FileNotFoundError:
        return [f"manifest {manifest} is missing"]
    except (ManifestError, OSError) as e:
        return [f"manifest {manifest} invalid: {e}"]
    try:
        index = tracked(root, scope)
    except RuntimeError as e:
        return [str(e)]
    errors = []
    for path in sorted(set(expected) - set(index)):
        errors.append(f"{path}: protected file no longer tracked (removed)")
    for path in sorted(set(index) - set(expected)):
        errors.append(f"{path}: tracked under the protected scope but not in the manifest (added)")
    for path in sorted(set(index) & set(expected)):
        problem = _path_problem(path, scope)
        if problem:
            errors.append(f"{path!r}: {problem}")
            continue
        if index[path] not in REGULAR_MODES:
            errors.append(f"{path}: unexpected git file type (mode {index[path]})")
            continue
        p = root / path
        try:
            if stat.S_ISLNK(p.lstat().st_mode) or any(stat.S_ISLNK(a.lstat().st_mode) for a in p.parents
                                                       if a != root and root in a.parents):
                errors.append(f"{path}: symbolic link in the checkout")
                continue
            actual = _file_sha256(p)
        except FileNotFoundError:
            errors.append(f"{path}: tracked but missing from the checkout")
            continue
        except OSError as e:
            errors.append(f"{path}: cannot be read as a regular file ({e.strerror or e})")
            continue
        if actual != expected[path]:
            errors.append(f"{path}: content changed (expected sha256 {expected[path][:12]}…, got {actual[:12]}…)")
    return errors


def history_has(root: Path, commit: str) -> bool:
    r = subprocess.run(["git", "cat-file", "-e", f"{commit}^{{commit}}"], cwd=root, capture_output=True)
    return r.returncode == 0


def changed_lines(root: Path, base: str, path: str) -> list[str]:
    r = subprocess.run(["git", "diff", "-U0", base, "--", path], cwd=root, capture_output=True, text=True, check=True)
    return sorted(ln[0] + ln[1:].strip() for ln in r.stdout.splitlines()
                  if ln[:1] in "+-" and not ln.startswith(("+++", "---")))


def changed_paths(root: Path, base: str, scope=SCOPE) -> set[str]:
    r = subprocess.run(["git", "diff", "--name-only", base, "--", *scope], cwd=root, capture_output=True,
                       text=True, check=True)
    return set(r.stdout.split())


def pre_gate_diff(root: Path, base: str, path: str, pinned: list[str], allowed=(), scope=SCOPE):
    """Complementary check. ``NOT_APPLICABLE`` without ``base`` in history, else a list of errors."""
    if not history_has(root, base):
        return NOT_APPLICABLE
    errors = []
    extra = changed_paths(root, base, scope) - {path} - set(allowed)
    if extra:
        errors.append(f"changed since {base[:12]} outside the authorized change: {sorted(extra)}")
    if changed_lines(root, base, path) != sorted(pinned):
        errors.append(f"{path}: changed lines since {base[:12]} differ from the pinned gate diff")
    return errors
