"""Provider-neutral sanitization and export-format safety checks (ADR 0015; A-14 §9).

Two jobs, kept apart:

1. `Sanitizer.text()` replaces sensitive values with stable placeholders before anything is
   persisted or published. Rules: neutral patterns below + provider pattern packs
   (`eef.providers.<cloud>.patterns.PACK`) + registered secrets (exact values and every
   fragment of `FRAGMENT` characters or more, the credential-guard rule of this repository).
2. `scan_bytes()` / `scan_path()` report what must not be published: sensitive values that
   survived, active content in HTML/SVG/Markdown, spreadsheet formulas in CSV, embedded metadata
   in PNG/PDF, and unsafe or sensitive members of gzip/tar archives (scanned recursively).
   Scanning never modifies a file; a finding blocks publication.

Placeholders never match a rule (`<email-1>`, `<ipv4-2>`, ...). Documentation-only values pass:
example.com/.org/.net and the RFC 2606 TLDs, RFC 5737 IPv4 ranges, loopback.
"""

from __future__ import annotations

import gzip
import io
import re
import tarfile
import zlib
from collections import Counter
from pathlib import Path

FRAGMENT = 12

NEUTRAL: dict[str, re.Pattern] = {
    "private key block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}"),
    "github token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b"),
    "bearer credential": re.compile(r"(?i)(?<=bearer )[A-Za-z0-9._~+/=-]{16,}"),
    "url credentials": re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@(?!(?:[a-z0-9-]+\.)*(?:example\.(?:com|org|net)|[a-z0-9-]+\.(?:test|invalid|example|localhost))\b)"
                        r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"),
    "ipv4": re.compile(r"(?<![0-9A-Za-z.])(?!127\.0\.0\.1(?![0-9]))(?!0\.0\.0\.0(?![0-9]))(?!192\.0\.2\.)(?!198\.51\.100\.)(?!203\.0\.113\.)"
                       r"(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}(?![0-9.])"),
    "local user path": re.compile(r"(?:/home/|/Users/|[A-Za-z]:\\Users\\)(?!<)[A-Za-z0-9._-]+"),
}
# names that may follow an @ without being an address (package scopes, decorators in code)
_EMAIL_ALLOW = re.compile(r"^(noreply@anthropic\.com|[a-z0-9.-]+@users\.noreply\.github\.com)$")


class Sanitizer:
    def __init__(self, packs: list[dict[str, re.Pattern]] | None = None, secrets: list[str] | None = None):
        self.rules: dict[str, re.Pattern] = dict(NEUTRAL)
        for pack in packs or []:
            for k, rx in pack.items():
                self.rules[k] = rx
        self.secrets: list[str] = []
        for s in secrets or []:
            self.add_secret(s)
        self.placeholders: dict[tuple[str, str], str] = {}
        self.counts: Counter = Counter()

    def add_secret(self, value: str) -> None:
        if value and len(value) >= 8 and value not in self.secrets:
            self.secrets.append(value)

    def _ph(self, kind: str, value: str) -> str:
        key = (kind, value)
        if key not in self.placeholders:
            n = sum(1 for k in self.placeholders if k[0] == kind) + 1
            self.placeholders[key] = "<" + re.sub(r"[^a-z0-9]+", "-", kind.lower()).strip("-") + f"-{n}>"
        self.counts[kind] += 1
        return self.placeholders[key]

    def _fragments(self, s: str):
        if len(s) <= FRAGMENT:
            yield s
            return
        for i in range(len(s) - FRAGMENT + 1):
            yield s[i:i + FRAGMENT]

    def text(self, text: str) -> str:
        for s in sorted(self.secrets, key=len, reverse=True):
            if s in text:
                text = text.replace(s, self._ph("registered secret", s))
        for s in self.secrets:
            for frag in self._fragments(s):
                if frag in text:
                    text = text.replace(frag, self._ph("registered secret fragment", s))
        for kind, rx in self.rules.items():
            def repl(m, kind=kind):
                if kind == "email" and _EMAIL_ALLOW.match(m.group(0)):
                    return m.group(0)
                return self._ph(kind, m.group(0))
            text = rx.sub(repl, text)
        return text

    def findings(self, text: str) -> list[str]:
        out = []
        for kind, rx in self.rules.items():
            for m in rx.finditer(text):
                if kind == "email" and _EMAIL_ALLOW.match(m.group(0)):
                    continue
                out.append(kind)
        for s in self.secrets:
            if any(f in text for f in self._fragments(s)):
                out.append("registered secret")
        return sorted(set(out))

    def report(self) -> dict:
        return {"replacements": dict(sorted(self.counts.items())),
                "distinct_values": dict(sorted(Counter(k for k, _ in self.placeholders).items()))}


# --- export-format safety ------------------------------------------------------------------------
_ACTIVE_MARKUP = [
    ("script element", re.compile(r"<\s*script\b", re.I)),
    ("event handler attribute", re.compile(r"\son[a-z]+\s*=", re.I)),
    ("javascript url", re.compile(r"javascript\s*:", re.I)),
    ("embedded frame or object", re.compile(r"<\s*(?:iframe|object|embed|foreignObject)\b", re.I)),
    ("external reference", re.compile(r"(?:\b(?:href|src|xlink:href)\s*=\s*[\"']?\s*(?:https?:)?//)|(?:url\(\s*[\"']?\s*(?:https?:)?//)|@import", re.I)),
    ("meta refresh", re.compile(r"<\s*meta[^>]+http-equiv\s*=\s*[\"']?refresh", re.I)),
]
_MD_ACTIVE = [
    ("script element", re.compile(r"<\s*script\b", re.I)),
    ("javascript url", re.compile(r"\]\(\s*javascript:", re.I)),
    ("external image", re.compile(r"!\[[^\]]*\]\(\s*https?://", re.I)),
    ("raw html event handler", re.compile(r"<[a-z][^>]*\son[a-z]+\s*=", re.I)),
]
_CSV_FORMULA = re.compile(r"(?:^|,)\s*\"?[=+\-@\t\r]")


def csv_cell(value) -> str:
    """A CSV-safe text cell: a leading formula character is neutralized with an apostrophe."""
    s = "" if value is None else str(value)
    if s[:1] in ("=", "+", "-", "@", "\t", "\r") and not re.fullmatch(r"-?[0-9]+(\.[0-9]+)?([eE][-+]?[0-9]+)?", s):
        return "'" + s
    return s


def _csv_findings(text: str) -> list[str]:
    import csv
    out = []
    for row in csv.reader(io.StringIO(text)):
        for cell in row:
            if cell[:1] in ("=", "+", "-", "@", "\t", "\r") and not re.fullmatch(r"-?[0-9]+(\.[0-9]+)?([eE][-+]?[0-9]+)?", cell):
                out.append("csv formula cell")
    return out


def _png_findings(data: bytes) -> list[str]:
    if not data.startswith(b"\x89PNG\r\n\x1a\n"):
        return ["png signature invalid"]
    out, i = [], 8
    while i + 8 <= len(data):
        n = int.from_bytes(data[i:i + 4], "big")
        kind = data[i + 4:i + 8]
        if kind in (b"tEXt", b"iTXt", b"zTXt", b"eXIf", b"iCCP", b"tIME"):
            out.append(f"png metadata chunk {kind.decode()}")
        i += 12 + n
    return out


def _pdf_findings(data: bytes) -> list[str]:
    out = []
    for marker, name in ((b"/JavaScript", "pdf javascript"), (b"/JS", "pdf javascript"), (b"/OpenAction", "pdf open action"),
                         (b"/Launch", "pdf launch action"), (b"/URI", "pdf external link"), (b"/EmbeddedFile", "pdf embedded file"),
                         (b"/Author", "pdf author metadata"), (b"/Producer", "pdf producer metadata"), (b"<x:xmpmeta", "pdf xmp metadata")):
        if marker in data:
            out.append(name)
    return sorted(set(out))


def scan_bytes(name: str, data: bytes, sanitizer: Sanitizer | None = None, depth: int = 0) -> list[dict]:
    """Findings for one artifact. `name` decides the format (extension)."""
    san = sanitizer or Sanitizer()
    low = name.lower()
    out: list[dict] = []

    def add(kind, detail=""):
        out.append({"path": name, "kind": kind, "detail": detail})

    if depth > 4:
        add("archive nesting too deep")
        return out
    if low.endswith((".tar.gz", ".tgz", ".tar")):
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                for m in tf.getmembers():
                    mname = f"{name}!{m.name}"
                    if m.name.startswith("/") or ".." in Path(m.name).parts:
                        out.append({"path": mname, "kind": "archive path traversal", "detail": ""})
                    if m.issym() or m.islnk() or m.isdev():
                        out.append({"path": mname, "kind": "archive link or device member", "detail": ""})
                    if m.isfile():
                        out.extend(scan_bytes(mname, tf.extractfile(m).read(), san, depth + 1))
                    if m.uname or m.gname or m.uid or m.gid:
                        out.append({"path": mname, "kind": "archive owner metadata", "detail": f"{m.uname or m.uid}"})
        except tarfile.TarError as exc:
            add("archive unreadable", str(exc)[:80])
        return out
    if low.endswith(".gz"):
        if len(data) > 9 and data[4:8] != b"\x00\x00\x00\x00":
            add("gzip timestamp metadata")
        if len(data) > 3 and data[3] & 0x08:
            add("gzip original filename metadata")
        try:
            return out + scan_bytes(name[:-3], gzip.decompress(data), san, depth + 1)
        except (OSError, EOFError, zlib.error) as exc:
            add("gzip unreadable", str(exc)[:80])
            return out
    if low.endswith(".png"):
        return [{"path": name, "kind": k, "detail": ""} for k in _png_findings(data)]
    if low.endswith(".pdf"):
        out = [{"path": name, "kind": k, "detail": ""} for k in _pdf_findings(data)]
        text = data.decode("latin-1")
    else:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            add("binary file of unknown format")
            return out
    for k in san.findings(text):
        add("sensitive value", k)
    if low.endswith((".html", ".htm", ".svg", ".xml")):
        for k, rx in _ACTIVE_MARKUP:
            if rx.search(text):
                add("active or external content", k)
    if low.endswith(".md"):
        for k, rx in _MD_ACTIVE:
            if rx.search(text):
                add("active or external content", k)
    if low.endswith(".csv"):
        for k in sorted(set(_csv_findings(text))):
            add(k)
    return out


def scan_path(path: Path, sanitizer: Sanitizer | None = None, root: Path | None = None) -> list[dict]:
    files = [path] if path.is_file() else sorted(p for p in path.rglob("*") if p.is_file())
    out = []
    for f in files:
        rel = str(f.relative_to(root)) if root else str(f)
        out.extend(scan_bytes(rel, f.read_bytes(), sanitizer))
    return out
