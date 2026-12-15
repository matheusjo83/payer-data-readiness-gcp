"""Reading a file through a checked directory chain (A24A-SIGN.2, item D). pdr: security-relevant

``open_checked(path)`` walks from an anchor directory (``/`` in production) one component at a time,
each opened with ``O_NOFOLLOW`` relative to the previous directory descriptor, and checks every
descriptor with ``fstat``:

- trusted mode (trust configuration, protected state, pinned executables): every directory and the file
  are owned by root or by ``owner_uid``, and none is writable by group or others;
- untrusted mode (the authorization source): no ownership rule, but still no symbolic link anywhere and
  only directories and one regular file.

The bytes are read from the **same descriptor** that was checked; afterwards the name is looked up
again (``fstatat`` without following) and must still be the same inode, size and modification time
(``replaced_during_read`` otherwise). There is no second opening by path.

Platform requirements: ``O_NOFOLLOW``, ``O_DIRECTORY`` and ``dir_fd`` support (Linux, macOS). Without
them every call raises (fail closed). Limits: whoever owns the checked chain (root, or the same OS user
for ``owner_uid``) can change it; ownership protects only against other non-root users. An agent with
root-equivalent rights (``sudo``, the ``docker`` group of a rootful daemon) is not stopped by this check
(doc 48 §2).
"""

from __future__ import annotations

import errno
import os
import stat
from pathlib import PurePosixPath

_FLAGS_OK = all(hasattr(os, f) for f in ("O_NOFOLLOW", "O_DIRECTORY")) and os.open in os.supports_dir_fd \
    and os.stat in os.supports_dir_fd


class ProtectedFileError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code = code
        super().__init__(f"{code}: {detail}" if detail else code)


def _norm(path: str) -> PurePosixPath:
    s = str(path)
    p = PurePosixPath(s)
    if not p.is_absolute() or s != str(p) or any(x in ("..", ".") for x in p.parts) or "//" in s:
        raise ProtectedFileError("path_not_normalized", s)
    return p


def _check(st: os.stat_result, *, trusted: bool, owner_uid: int | None, want: str, name: str) -> None:
    if want == "dir" and not stat.S_ISDIR(st.st_mode):
        raise ProtectedFileError("unexpected_file_type", f"{name}: not a directory")
    if want == "file" and not stat.S_ISREG(st.st_mode):
        raise ProtectedFileError("unexpected_file_type", f"{name}: not a regular file")
    if not trusted:
        return
    if st.st_uid not in {0, owner_uid}:
        raise ProtectedFileError("bad_owner", name)
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise ProtectedFileError("writable_by_others", name)


def _open(name: str, dfd: int, flags: int, label: str) -> int:
    try:
        return os.open(name, flags | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=dfd)
    except OSError as e:
        if e.errno == errno.ENOENT:
            raise FileNotFoundError(label) from None
        if e.errno in (errno.ELOOP, errno.EMLINK) or (e.errno == errno.ENOTDIR and flags & os.O_DIRECTORY):
            raise ProtectedFileError("symlink_or_not_directory", label) from None
        raise ProtectedFileError("open_failed", f"{label}: {e.strerror}") from None


def open_dir(path: str, *, trusted: bool = True, owner_uid: int | None = 0, anchor: str = "/",
             forbidden_roots: tuple = ()) -> int:
    """Descriptor of a checked directory (the caller closes it)."""
    if not _FLAGS_OK:
        raise ProtectedFileError("platform_unsupported", "O_NOFOLLOW/O_DIRECTORY/dir_fd required")
    p, a = _norm(path), _norm(anchor)
    if p.parts[:len(a.parts)] != a.parts:
        raise ProtectedFileError("outside_anchor", str(p))
    for root in forbidden_roots:
        r = PurePosixPath(os.path.realpath(root))
        if p.parts[:len(r.parts)] == r.parts:
            raise ProtectedFileError("inside_forbidden_root", str(p))
    fd = os.open(str(a), os.O_RDONLY | os.O_DIRECTORY | getattr(os, "O_CLOEXEC", 0))
    try:
        _check(os.fstat(fd), trusted=trusted, owner_uid=owner_uid, want="dir", name=str(a))
        cur = a
        for comp in p.parts[len(a.parts):]:
            cur = cur / comp
            nfd = _open(comp, fd, os.O_RDONLY | os.O_DIRECTORY, str(cur))
            os.close(fd)
            fd = nfd
            _check(os.fstat(fd), trusted=trusted, owner_uid=owner_uid, want="dir", name=str(cur))
        return fd
    except BaseException:
        os.close(fd)
        raise


def open_checked(path: str, *, max_bytes: int, trusted: bool = True, owner_uid: int | None = 0, anchor: str = "/",
                 forbidden_roots: tuple = ()) -> tuple[int, int, os.stat_result]:
    """(directory fd, file fd, file stat) after every check; the caller closes both descriptors."""
    p = _norm(path)
    dfd = open_dir(str(p.parent), trusted=trusted, owner_uid=owner_uid, anchor=anchor, forbidden_roots=forbidden_roots)
    try:
        ffd = _open(p.name, dfd, os.O_RDONLY | getattr(os, "O_NONBLOCK", 0), str(p))
    except BaseException:
        os.close(dfd)
        raise
    try:
        st = os.fstat(ffd)
        _check(st, trusted=trusted, owner_uid=owner_uid, want="file", name=str(p))
        if st.st_size > max_bytes:
            raise ProtectedFileError("too_large", str(p))
        return dfd, ffd, st
    except BaseException:
        os.close(ffd)
        os.close(dfd)
        raise


def read_fd(fd: int, max_bytes: int) -> bytes:
    chunks, total = [], 0
    while True:
        b = os.read(fd, min(1 << 20, max_bytes + 1 - total))
        if not b:
            return b"".join(chunks)
        chunks.append(b)
        total += len(b)
        if total > max_bytes:
            raise ProtectedFileError("too_large", "grew during read")


def same_object(dfd: int, name: str, st: os.stat_result, size: int) -> bool:
    try:
        now = os.stat(name, dir_fd=dfd, follow_symlinks=False)
    except OSError:
        return False
    return (now.st_dev, now.st_ino, now.st_size, now.st_mtime_ns) == (st.st_dev, st.st_ino, size, st.st_mtime_ns)


def read(path: str, *, max_bytes: int, trusted: bool = True, owner_uid: int | None = 0, anchor: str = "/",
         forbidden_roots: tuple = (), _after_open=None) -> bytes:
    """Bytes of `path` read from the checked descriptor; raises FileNotFoundError when a component is absent."""
    dfd, ffd, st = open_checked(path, max_bytes=max_bytes, trusted=trusted, owner_uid=owner_uid, anchor=anchor,
                                forbidden_roots=forbidden_roots)
    try:
        if _after_open:
            _after_open()  # tests: replace or modify the file between the checks and the read
        data = read_fd(ffd, max_bytes)
        if not same_object(dfd, PurePosixPath(path).name, st, len(data)) or os.fstat(ffd).st_mtime_ns != st.st_mtime_ns:
            raise ProtectedFileError("replaced_during_read", str(path))
        return data
    finally:
        os.close(ffd)
        os.close(dfd)
