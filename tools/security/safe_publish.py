"""A201-F1: safe generation and publication of EEF report directories (A-21 §3). Offline.

The kit's `write_report` renders a report directory from an already sanitized document. This
module wraps that step so that nothing reaches the public tree unless every produced file passed
EEF-20 verification:

1. **Stage outside the public tree.** Generation runs in a fresh private directory (mode 0700)
   under the system temporary area; a staging root inside the public tree is refused.
2. **Inventory.** Only regular files with an allowed suffix, a plain name (no hidden, encoded or
   sensitive-looking names), bounded size, depth and count; symlinks, devices, FIFOs and empty
   names are refused. Every file must decode as strict UTF-8 without control characters.
3. **Verify every file**, independently of how it was produced:
   - EEF-20 `EvidenceSanitizer.findings()` (repository rules plus the kit's sanitizer with the GCP
     pack) on the raw text, on HTML-unescaped text and, for JSON, on the re-serialized parsed
     value (so `\\u0040`-style escapes and nested structures are checked decoded);
   - the kit's own `scan_path` over the whole staging directory;
   - active content in HTML/SVG (scripts, event handlers, external references) is refused;
   - each `MANIFEST.json` named by the caller must list exactly the files of its directory with
     matching sizes and digests (unexpected or missing files are refused); files outside a
     manifest directory are still inventoried and verified.
4. **Publish exactly what was verified.** The verified bytes are kept in memory and written from
   memory into a private sibling directory of the destination; the staged files are never copied
   after verification, so a change to them after verification cannot reach the public tree. The
   written files are re-hashed, then the directory is swapped in with renames: readers see the old
   complete directory or the new complete directory: on Linux the swap is one atomic
   `renameat2(RENAME_EXCHANGE)`. Where that is unsupported, a **non-atomic** two-step rename is
   used: the destination is absent for an instant, never partial. A failed post-swap check
   restores the previous version, and `recover()` (run at the start of every publication) moves a
   complete previous version back if a process died between the two renames.
5. **Re-check after the swap**; any difference removes the published directory and refuses.
6. **Always clean up** staging and intermediate directories, on success, failure or cancellation.

Errors carry rule kinds, counts and file positions only, never content or values; a file whose
name itself is suspicious is reported as `<file N>`. A refusal raises `PublishRefused`: callers
record it and continue; it never blocks infrastructure cleanup (that runs elsewhere and does not
depend on evidence publication).

The kit core (`eef/`) is not modified; this is a GCP-repository wrapper around it.
"""

from __future__ import annotations

import ctypes
import errno
import hashlib
import html
import json
import os
import re
import secrets
import shutil
import stat
import sys
import tempfile
import threading
from pathlib import Path
from typing import Callable

from tools.security.evidence_sanitizer import EvidenceSanitizer

REPO = Path(__file__).resolve().parents[2]
ALLOWED_SUFFIXES = frozenset({".json", ".md", ".html", ".csv", ".svg", ".txt"})
MAX_FILE_BYTES = 5 * 1024 * 1024
MAX_FILES = 200
MAX_DEPTH = 3
NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
CONTROL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")
ACTIVE = [  # (kind, regex) refused in .html and .svg
    ("script element", re.compile(r"(?i)<\s*script\b")),
    ("event handler attribute", re.compile(r"(?i)\son[a-z]+\s*=")),
    ("javascript url", re.compile(r"(?i)javascript:")),
    ("foreign object", re.compile(r"(?i)<\s*foreignObject\b")),
    ("external reference", re.compile(r"(?i)\b(?:href|src|xlink:href|action)\s*=\s*[\"']?\s*(?!#)[a-z][a-z0-9+.-]*:")),
    ("css import or url", re.compile(r"(?i)@import|url\(\s*[\"']?\s*(?!#)[a-z][a-z0-9+.-]*:")),
    ("iframe or embed", re.compile(r"(?i)<\s*(?:iframe|embed|object)\b")),
]
SVG_NAMESPACES = ("http://www.w3.org/2000/svg", "http://www.w3.org/1999/xlink", "http://www.w3.org/1999/xhtml")


class PublishRefused(RuntimeError):
    """Nothing was published. The message holds kinds and positions only."""


class PublishCancelled(PublishRefused):
    pass


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _inside(p: Path, root: Path) -> bool:
    try:
        p.resolve().relative_to(root.resolve())
        return True
    except ValueError:
        return False


def _check_cancel(cancel: threading.Event | None, phase: str) -> None:
    if cancel is not None and cancel.is_set():
        raise PublishCancelled(f"cancelled during {phase}; nothing published")


def _inventory(root: Path, san: EvidenceSanitizer) -> tuple[dict[str, bytes], list[str]]:
    """Regular files under root as {relative posix path: bytes}; problems as kinds (no values)."""
    files: dict[str, bytes] = {}
    problems: list[str] = []
    n = 0
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        d = Path(dirpath)
        depth = len(d.relative_to(root).parts)
        for name in sorted(dirnames):
            st = os.lstat(d / name)
            n += 1
            if stat.S_ISLNK(st.st_mode):
                problems.append(f"<entry {n}>: symbolic link")
            elif depth + 1 > MAX_DEPTH:
                problems.append(f"<entry {n}>: directory too deep")
            elif not NAME.match(name) or san.findings(name):
                problems.append(f"<entry {n}>: refused directory name")
        dirnames[:] = [x for x in dirnames if not stat.S_ISLNK(os.lstat(d / x).st_mode)]
        for name in sorted(filenames):
            n += 1
            p = d / name
            rel = p.relative_to(root).as_posix()
            label = rel if (NAME.match(name) and not san.findings(rel)) else f"<file {n}>"
            st = os.lstat(p)
            if not stat.S_ISREG(st.st_mode):
                problems.append(f"{label}: not a regular file")
                continue
            if label.startswith("<file"):
                problems.append(f"{label}: refused file name")
                continue
            if p.suffix.lower() not in ALLOWED_SUFFIXES:
                problems.append(f"{label}: unsupported format")
                continue
            if st.st_size > MAX_FILE_BYTES:
                problems.append(f"{label}: too large")
                continue
            try:
                fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
            except OSError:
                problems.append(f"{label}: changed while reading (symbolic link or removed)")
                continue
            with os.fdopen(fd, "rb") as fh:
                if not stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                    problems.append(f"{label}: not a regular file")
                    continue
                files[rel] = fh.read(MAX_FILE_BYTES + 1)
            if len(files) > MAX_FILES:
                problems.append("too many files")
                break
    return files, problems


def _verify_file(rel: str, data: bytes, san: EvidenceSanitizer) -> list[str]:
    try:
        text = data.decode("utf-8", errors="strict")
    except UnicodeDecodeError:
        return [f"{rel}: not UTF-8 text"]
    if CONTROL.search(text):
        return [f"{rel}: control characters"]
    kinds = set(san.findings(text))
    unescaped = html.unescape(text)
    if unescaped != text:
        kinds |= set(san.findings(unescaped))
    suffix = Path(rel).suffix.lower()
    if suffix == ".json":
        try:
            parsed = json.loads(text)
        except ValueError:
            return [f"{rel}: invalid JSON"]
        kinds |= set(san.findings(json.dumps(parsed, ensure_ascii=False)))
    if suffix in (".html", ".svg"):
        probe = unescaped
        for ns in SVG_NAMESPACES:
            probe = probe.replace(ns, "")
        for kind, rx in ACTIVE:
            if rx.search(probe):
                kinds.add(kind)
    return [f"{rel}: {k}" for k in sorted(kinds)]


def _verify_manifest(files: dict[str, bytes], prefix: str = "") -> list[str]:
    """MANIFEST.json in directory `prefix` must list exactly the files below it."""
    pre = f"{prefix.strip('/')}/" if prefix.strip("/") else ""
    mpath = f"{pre}MANIFEST.json"
    if mpath not in files:
        return [f"{mpath} missing"]
    try:
        entries = json.loads(files[mpath])["entries"]
        listed = {pre + e["path"]: e for e in entries}
    except (ValueError, KeyError, TypeError):
        return [f"{mpath}: unreadable entries"]
    problems = []
    produced = {k for k in files if k.startswith(pre)} - {mpath}
    for rel in sorted(produced - set(listed)):
        problems.append(f"{rel}: unexpected file (not in MANIFEST.json)")
    for rel in sorted(set(listed) - produced):
        problems.append(f"{mpath}: lists a missing file ({len(problems) + 1})")
    for rel in sorted(produced & set(listed)):
        e = listed[rel]
        if e.get("sha256") != _sha(files[rel]) or e.get("bytes") != len(files[rel]):
            problems.append(f"{rel}: digest or size differs from {mpath}")
    return problems


def _kit_scan(root: Path) -> list[str]:
    try:
        from eef.core.sanitize import Sanitizer, scan_path
        from eef.providers.gcp.patterns import PACK
    except ImportError:  # pragma: no cover - the kit is vendored here
        return ["kit scanner unavailable"]
    return sorted({f"{f.get('kind')}" for f in scan_path(root, Sanitizer(packs=[PACK]), root)})


_RENAME_EXCHANGE = 2  # linux/fs.h


def _exchange(a: Path, b: Path) -> bool:
    """Atomically swap two directory entries with renameat2(RENAME_EXCHANGE) (Linux 3.15+, on
    ext4, tmpfs, xfs, btrfs). Returns False when unsupported, so the caller falls back."""
    if not sys.platform.startswith("linux"):
        return False
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        fn = libc.renameat2
    except (OSError, AttributeError):
        return False
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    at_fdcwd = -100
    if fn(at_fdcwd, os.fsencode(a), at_fdcwd, os.fsencode(b), _RENAME_EXCHANGE) == 0:
        return True
    err = ctypes.get_errno()
    if err in (errno.ENOSYS, errno.EINVAL, errno.EOPNOTSUPP):
        return False
    raise OSError(err, "renameat2 exchange failed")


def recover(dest: Path | str) -> str | None:
    """Repair an interrupted publication (process killed between two renames).

    A `.<name>.old-*` directory always holds a complete, previously verified tree. If the
    destination is missing and exactly one such directory exists, it is moved back; stale ones
    are removed once the destination exists. `.<name>.publishing-*` directories may be incomplete
    and are only removed, never restored. Returns what was done, or None."""
    dest = Path(dest)
    if not dest.parent.is_dir():
        return None
    olds = sorted(dest.parent.glob(f".{dest.name}.old-*"))
    partial = sorted(dest.parent.glob(f".{dest.name}.publishing-*")) + sorted(dest.parent.glob(f".{dest.name}.bad-*"))
    done = None
    if not os.path.lexists(dest) and len(olds) == 1 and olds[0].is_dir() and not olds[0].is_symlink():
        os.rename(olds[0], dest)
        olds, done = [], "previous version restored after an interrupted publication"
    if os.path.lexists(dest):
        for o in olds:
            _rmtree(o)
    elif len(olds) > 1:
        raise PublishRefused("several previous versions and no destination: manual recovery needed; nothing changed")
    for d in partial:
        _rmtree(d)
    return done or ("leftovers removed" if (olds or partial) else None)


def _rmtree(p: Path | None) -> None:
    if p is not None and os.path.lexists(p):
        shutil.rmtree(p, ignore_errors=True)


def publish(generate: Callable[[Path], None], dest: Path | str, sanitizer: EvidenceSanitizer, *,
            cancel: threading.Event | None = None, staging_root: Path | str | None = None,
            public_root: Path | str = REPO, manifest_dirs: tuple[str, ...] = ("",),
            _hooks: dict | None = None) -> dict:
    """Generate into private staging, verify everything, publish exactly the verified bytes.

    Returns {"files": n, "bytes": total, "sha256": {path: digest}}. Raises PublishRefused (or
    PublishCancelled); staging and intermediate directories are removed in every case."""
    dest = Path(dest)
    hooks = _hooks or {}
    recovered = recover(dest)
    root = Path(staging_root) if staging_root is not None else Path(tempfile.gettempdir())
    if _inside(root, Path(public_root)):
        raise PublishRefused("staging root is inside the public tree; nothing generated")
    staging = pub_tmp = old = None
    try:
        staging = Path(tempfile.mkdtemp(prefix="pdr-eef-staging-", dir=root))
        os.chmod(staging, 0o700)
        out = staging / "out"
        out.mkdir(mode=0o700)
        _check_cancel(cancel, "staging")
        try:
            generate(out)
        except PublishRefused:
            raise
        except Exception as exc:  # noqa: BLE001 - only the class is reported (the message may hold content)
            raise PublishRefused(f"generation failed ({type(exc).__name__}); nothing published") from None
        _check_cancel(cancel, "generation")
        for p in out.rglob("*"):
            if not p.is_symlink():
                os.chmod(p, 0o700 if p.is_dir() else 0o600)

        files, problems = _inventory(out, sanitizer)
        if not problems:
            for rel, data in sorted(files.items()):
                problems += _verify_file(rel, data, sanitizer)
            for d in manifest_dirs:
                problems += _verify_manifest(files, d)
            problems += [f"kit scan: {k}" for k in _kit_scan(out)]
        if not files and not problems:
            problems.append("no files produced")
        if problems:
            raise PublishRefused(f"{len(problems)} verification problem(s); nothing published: {problems[:20]}")
        verified = {rel: (data, _sha(data)) for rel, data in files.items()}
        if "after_verify" in hooks:
            hooks["after_verify"](out)
        _check_cancel(cancel, "verification")

        dest.parent.mkdir(parents=True, exist_ok=True)
        pub_tmp = Path(tempfile.mkdtemp(prefix=f".{dest.name}.publishing-", dir=dest.parent))
        os.chmod(pub_tmp, 0o700)
        epoch = os.environ.get("SOURCE_DATE_EPOCH")
        for rel, (data, _digest) in sorted(verified.items()):
            target = pub_tmp / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
        if "after_write" in hooks:
            hooks["after_write"](pub_tmp)
        for rel, (_data, digest) in verified.items():
            if _sha((pub_tmp / rel).read_bytes()) != digest:
                raise PublishRefused(f"{rel}: written bytes differ from the verified bytes; nothing published")
        written, _ = _inventory(pub_tmp, sanitizer)
        if set(written) != set(verified):
            raise PublishRefused("publication directory holds files that were not verified; nothing published")
        for p in sorted(pub_tmp.rglob("*"), reverse=True):
            os.chmod(p, 0o755 if p.is_dir() else 0o644)
            if epoch:
                os.utime(p, (int(epoch), int(epoch)))
        os.chmod(pub_tmp, 0o755)
        _check_cancel(cancel, "publication")

        swap = "rename"
        if os.path.lexists(dest):
            if (_hooks or {}).get("no_exchange") is None and _exchange(pub_tmp, dest):
                swap = "exchange"            # atomic: readers see the old tree or the new one, never neither
                old = dest.with_name(f".{dest.name}.old-{secrets.token_hex(4)}")
                os.rename(pub_tmp, old)      # the previous tree, under an unambiguous recovery name
                pub_tmp = None
            else:
                swap = "two-step rename"     # fallback: the destination is briefly absent, never partial
                old = dest.with_name(f".{dest.name}.old-{secrets.token_hex(4)}")
                os.rename(dest, old)
        if pub_tmp is not None:
            try:
                os.rename(pub_tmp, dest)
            except OSError:
                if old is not None:
                    os.rename(old, dest)
                    old = None
                raise PublishRefused("could not move the verified directory into place; previous content kept") from None
            pub_tmp = None
        if "after_swap" in hooks:
            hooks["after_swap"](dest)

        final, _ = _inventory(dest, sanitizer)
        if {k: _sha(v) for k, v in final.items()} != {k: d for k, (_b, d) in verified.items()}:
            bad = dest.with_name(f".{dest.name}.bad-{secrets.token_hex(4)}")
            os.rename(dest, bad)
            if old is not None:                    # restore the previous valid version
                os.rename(old, dest)
                old = None
            _rmtree(bad)
            raise PublishRefused("published directory differed from the verified content; previous version restored")
        return {"files": len(verified), "bytes": sum(len(b) for b, _d in verified.values()), "swap": swap, "recovered": recovered,
                "sha256": {k: d for k, (_b, d) in sorted(verified.items())}}
    finally:
        _rmtree(staging)
        _rmtree(pub_tmp)
        _rmtree(old)


def publish_report(doc: dict, dest: Path | str, sanitizer: EvidenceSanitizer, origin: list[str], *,
                   cancel: threading.Event | None = None, staging_root: Path | str | None = None) -> dict:
    """The kit's report for `doc` (already sanitized by the caller), published through `publish`."""
    left = sanitizer.findings(doc)
    if left:
        raise PublishRefused(f"input document not clean ({len(left)} kind(s)); nothing generated")

    def gen(out: Path) -> None:
        from tools.eef import eef as cli
        errs = cli.write_report(doc, out, "gcp", origin)
        if errs:
            raise PublishRefused(f"report generation refused by the kit ({len(errs)} contract error(s)); nothing published")

    return publish(gen, dest, sanitizer, cancel=cancel, staging_root=staging_root)
