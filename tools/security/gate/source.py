"""Source of signed authorizations (A24A-SIGN.2, item A; doc 48 §4). pdr: security-relevant

The source is **untrusted storage**: any directory, writable by the agent. Integrity and authenticity come only
from the signature (SG4) checked against the trust configuration; revocation is checked by SG4 against the trust
configuration and the policy, independently of the source. The source only has to be unambiguous and bounded.

Layout (fixed, nothing else allowed):

    <root>/<auth-id>/record.json            canonical record (pdr.signed-authorization/1.3), at most 64 KiB
    <root>/<auth-id>/record.json.sig        SSHSIG, at most 16 KiB
    <root>/<auth-id>/evidence/{sbom,conventional_scan,compiled_scan,provenance}.json   at most 16 MiB each
    <root>/<auth-id>/stages/SG0..SG3/<sha256>.json   stage result records named by their hash (at most 64 per stage)
    <root>/<auth-id>/supplementary/<sha256>.json     supplementary advisory records (contract 1.3), only when the
                                                     record names any; named by their hash

Rules: at most 256 bundles and 256 MiB in total; directory names must be the record ID; only regular files and
directories, no symbolic link anywhere (read with `O_NOFOLLOW` through directory descriptors); every record in the
source must parse (a malformed or misplaced bundle makes the whole source `source_malformed`: no silent skipping);
a lookup for (image ID, kind, entry point) must match **exactly one** record (`approval_absent` for none,
`authorization_ambiguous` for more, even identical ones). The bundle returned is handed to SG4 unchanged; a
missing or unreadable source is `authorization_source_unavailable`.
"""

from __future__ import annotations

import hashlib
import os
import re
import stat

from tools.security.gate import authorization as A
from tools.security.gate import protected_file as PF

MAX_BUNDLES = 256
MAX_TOTAL = 256 << 20
MAX_EVIDENCE = 16 << 20
EVIDENCE_FILES = ("sbom", "conventional_scan", "compiled_scan", "provenance")
_AUTH = re.compile(r"^auth-[0-9a-f]{32}$")
_RESULT = re.compile(r"^[0-9a-f]{64}\.json$")


class SourceError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code = code
        super().__init__(f"{code}: {detail}" if detail else code)


def _listdir(dfd: int) -> list[str]:
    return sorted(os.listdir(dfd))


def _sub(dfd: int, name: str) -> int:
    try:
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), dir_fd=dfd)
    except OSError:
        raise SourceError("source_malformed", f"{name}: not a directory or a symbolic link") from None
    return fd


def _file(dfd: int, name: str, limit: int, budget: list) -> bytes:
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0), dir_fd=dfd)
    except OSError:
        raise SourceError("source_malformed", f"{name}: absent, not regular or a symbolic link") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            raise SourceError("source_malformed", f"{name}: not a regular file or too large")
        budget[0] -= st.st_size
        if budget[0] < 0:
            raise SourceError("source_malformed", "source larger than its total limit")
        try:
            return PF.read_fd(fd, limit)
        except PF.ProtectedFileError:
            raise SourceError("source_malformed", f"{name}: grew while read") from None
    finally:
        os.close(fd)


def _bundle(dfd: int, name: str, budget: list) -> dict:
    if not _AUTH.match(name):
        raise SourceError("source_malformed", f"{name}: unexpected entry")
    bfd = _sub(dfd, name)
    try:
        top = _listdir(bfd)
        if top not in (["evidence", "record.json", "record.json.sig", "stages"],
                       ["evidence", "record.json", "record.json.sig", "stages", "supplementary"]):
            raise SourceError("source_malformed", f"{name}: unexpected layout")
        rec = _file(bfd, "record.json", A.MAX_RECORD, budget)
        sig = _file(bfd, "record.json.sig", 16 * 1024, budget)
        try:
            parsed = A.parse(rec)
        except A.AuthorizationError as e:
            raise SourceError("source_malformed", f"{name}: record refused ({e})") from None
        if parsed["id"] != name:
            raise SourceError("source_malformed", f"{name}: directory is not the record ID")
        efd = _sub(bfd, "evidence")
        try:
            if _listdir(efd) != sorted(f"{n}.json" for n in EVIDENCE_FILES):
                raise SourceError("source_malformed", f"{name}: unexpected evidence files")
            evidence = {n: _file(efd, f"{n}.json", MAX_EVIDENCE, budget) for n in EVIDENCE_FILES}
        finally:
            os.close(efd)
        sfd = _sub(bfd, "stages")
        stages: dict = {}
        try:
            present = _listdir(sfd)
            if not set(present) <= set(A.STAGES):
                raise SourceError("source_malformed", f"{name}: unexpected stage directory")
            for st in present:
                tfd = _sub(sfd, st)
                try:
                    files = _listdir(tfd)
                    if len(files) > A.MAX_STAGE_RESULTS or not all(_RESULT.match(f) for f in files):
                        raise SourceError("source_malformed", f"{name}/{st}: unexpected stage record names")
                    stages[st] = []
                    for f in files:
                        b = _file(tfd, f, MAX_EVIDENCE, budget)
                        if hashlib.sha256(b).hexdigest() + ".json" != f:
                            raise SourceError("source_malformed", f"{name}/{st}/{f}: name is not its hash")
                        stages[st].append(b)
                finally:
                    os.close(tfd)
        finally:
            os.close(sfd)
        evidence["stages"] = stages
        evidence["supplementary"] = []
        if "supplementary" in top:
            ufd = _sub(bfd, "supplementary")
            try:
                files = _listdir(ufd)
                if not files or len(files) > A.MAX_SUPPLEMENTARY or not all(_RESULT.match(f) for f in files):
                    raise SourceError("source_malformed", f"{name}/supplementary: unexpected names")
                for f in files:
                    b = _file(ufd, f, MAX_EVIDENCE, budget)
                    if hashlib.sha256(b).hexdigest() + ".json" != f:
                        raise SourceError("source_malformed", f"{name}/supplementary/{f}: name is not its hash")
                    evidence["supplementary"].append(b)
            finally:
                os.close(ufd)
        return {"record": rec, "signature": sig, "evidence": evidence, "parsed": parsed}
    finally:
        os.close(bfd)


def load_all(root: str) -> list[dict]:
    try:
        dfd = PF.open_dir(root, trusted=False)
    except (FileNotFoundError, PF.ProtectedFileError) as e:
        raise SourceError("authorization_source_unavailable", str(e)) from None
    try:
        names = _listdir(dfd)
        if len(names) > MAX_BUNDLES:
            raise SourceError("source_malformed", "too many bundles")
        budget = [MAX_TOTAL]
        return [_bundle(dfd, n, budget) for n in names]
    finally:
        os.close(dfd)


def lookup(root: str, *, image_id: str, kind: str, entry_point: str) -> tuple[bytes, bytes, dict]:
    """(record, signature, evidence) of the single record for this image, kind and entry point."""
    found = [b for b in load_all(root) if b["parsed"]["artifact"]["image_id"] == image_id and b["parsed"]["kind"] == kind
             and entry_point in b["parsed"]["scope"]["entry_points"]]
    if not found:
        raise SourceError("approval_absent", "no record for this image, kind and entry point")
    if len(found) > 1:
        raise SourceError("authorization_ambiguous", f"{len(found)} records match")
    b = found[0]
    return b["record"], b["signature"], b["evidence"]
