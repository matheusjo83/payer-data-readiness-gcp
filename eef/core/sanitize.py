"""Provider-neutral sanitization and export-format safety checks (source repository ADR 0015).

Two jobs, kept apart:

1. `Sanitizer.text()` replaces sensitive values with stable placeholders before anything is
   persisted or published. Rules: neutral patterns below + provider pattern packs
   (`eef.providers.<cloud>.patterns.PACK`) + registered secrets (exact values and every
   fragment of `FRAGMENT` characters or more, the credential-guard rule). Base64, URL-encoded and
   HTML-entity-encoded spans that decode to a sensitive value are replaced as a whole.
2. `scan_bytes()` / `scan_path()` report what must not be published: sensitive values that
   survived (also encoded, or split by whitespace, quotes or concatenation), active content in
   HTML/SVG/Markdown (also entity-encoded), spreadsheet formulas in CSV, embedded metadata in
   PNG/JPEG/PDF/SVG, unsafe or sensitive members of gzip/tar/zip archives (scanned recursively,
   within size, member-count and depth limits), symbolic links and special files. Scanning
   never modifies a file. **A finding blocks publication, and so does anything the scanner
   cannot verify** (unknown binary, unreadable or over-limit archive, scan error): the scan
   fails safe.

Limits of a pattern-based sanitizer: an identifier no rule knows (a real resource name, for
example) is only caught when the caller registers it with `add_secret()`. Callers register the
names they know (project, account, bucket, instance names) before publishing.

Placeholders never match a rule (`<email-1>`, `<ipv4-2>`, ...). Documentation-only values pass:
example.com/.org/.net and the RFC 2606 TLDs, RFC 5737 IPv4 and RFC 3849 IPv6 ranges, loopback.
"""

from __future__ import annotations

import base64
import binascii
import gzip
import html
import io
import ipaddress
import os
import re
import stat
import tarfile
import urllib.parse
import zipfile
import zlib
from collections import Counter
from pathlib import Path

FRAGMENT = 12

# Scan limits (fail safe: exceeding one is a finding, never a silent pass)
MAX_DEPTH = 4                       # nested archive levels
MAX_FILE_BYTES = 64 * 1024 * 1024   # one file or one archive member
MAX_TOTAL_BYTES = 256 * 1024 * 1024 # all decompressed bytes of one top-level artifact
MAX_MEMBERS = 10_000                # members of one archive

NEUTRAL: dict[str, re.Pattern] = {
    "private key block": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(-----END [A-Z ]*PRIVATE KEY-----|$)"),
    "jwt": re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{5,}"),
    "github token": re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{40,})\b"),
    "bearer credential": re.compile(r"(?i)(?<=bearer )[A-Za-z0-9._~+/=-]{16,}"),
    "url credentials": re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)"),
    "aws access key id": re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA|AIPA)[0-9A-Z]{16}\b"),
    "aws secret access key": re.compile(r"(?i)aws_secret_access_key\s*[\"']?\s*[=:]\s*[\"']?[A-Za-z0-9/+=]{40}"),
    "azure storage or service bus key": re.compile(r"(?i)(?:AccountKey|SharedAccessKey)=[A-Za-z0-9+/=]{20,}"),
    "azure sas signature": re.compile(r"(?i)[?&]sig=[A-Za-z0-9%+/=]{16,}"),
    "azure client secret": re.compile(r"\b[A-Za-z0-9_~.-]{3}[0-9]Q~[A-Za-z0-9_~.-]{31,34}(?![A-Za-z0-9_~.-])"),
    "secret assignment": re.compile(
        r"(?i)\b(?:password|passwd|pwd|secret|client_secret|api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token)\b"
        r"[\"']?\s*[:=]\s*[\"']?(?![<$])(?![A-Za-z_][\w.]*\()[^\s\"',;<>]{8,}"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@(?!(?:[a-z0-9-]+\.)*(?:example\.(?:com|org|net)|[a-z0-9-]+\.(?:test|invalid|example|localhost))\b)"
                        r"[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}\b"),
    "ipv4": re.compile(r"(?<![0-9A-Za-z.])(?!127\.0\.0\.1(?![0-9]))(?!0\.0\.0\.0(?![0-9]))(?!192\.0\.2\.)(?!198\.51\.100\.)(?!203\.0\.113\.)"
                       r"(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])(?:\.(?:25[0-5]|2[0-4][0-9]|1?[0-9]?[0-9])){3}(?![0-9.])"),
    "ipv6": re.compile(r"(?<![0-9A-Za-z:.])(?:[0-9A-Fa-f]{0,4}:){2,7}[0-9A-Fa-f]{0,4}(?:%[0-9A-Za-z]+)?(?![0-9A-Za-z:])"),
    "local user path": re.compile(r"(?:/home/|/Users/|[A-Za-z]:\\Users\\)(?!<)[A-Za-z0-9._-]+"),
}
# names that may follow an @ without being an address
_EMAIL_ALLOW = re.compile(r"^(noreply@anthropic\.com|[a-z0-9.-]+@users\.noreply\.github\.com)$")
_DOC_V6 = ipaddress.ip_network("2001:db8::/32")
# kinds checked again after removing whitespace, quotes, '+' and line continuations (split tokens)
_SPLIT_KINDS = ("private key block", "jwt", "github token", "aws access key id", "azure client secret")
_B64 = re.compile(r"(?<![A-Za-z0-9+/_-])[A-Za-z0-9+/_-]{24,}={0,2}")


def _ipv6_ok(match: str) -> bool:
    """True when the match is a real, non-documentation, non-loopback IPv6 address."""
    if match.count(":") < 2 or not any(c in match for c in "abcdefABCDEF0123456789"):
        return False
    try:
        a = ipaddress.IPv6Address(match.split("%", 1)[0])
    except ValueError:
        return False
    return not (a.is_loopback or a.is_unspecified or a in _DOC_V6)


def _accept(kind: str, value: str) -> bool:
    if kind == "email":
        return not _EMAIL_ALLOW.match(value)
    if kind == "ipv6":
        return _ipv6_ok(value)
    return True


def _printable(b: bytes) -> str | None:
    try:
        t = b.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if not t or sum(ch.isprintable() or ch in "\n\r\t" for ch in t) / len(t) < 0.95:
        return None
    return t


def _decode_b64(span: str) -> str | None:
    s = span.replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return _printable(base64.b64decode(s, validate=True))
    except (binascii.Error, ValueError):
        return None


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
        """Register a value no rule knows (a real resource name, a token): it and every fragment
        of FRAGMENT characters are replaced and reported."""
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

    def _plain(self, text: str) -> list[str]:
        out = []
        for kind, rx in self.rules.items():
            for m in rx.finditer(text):
                if _accept(kind, m.group(0)):
                    out.append(kind)
        for s in self.secrets:
            if any(f in text for f in self._fragments(s)):
                out.append("registered secret")
        return out

    def text(self, text: str) -> str:
        def enc(m):
            dec = _decode_b64(m.group(0))
            return self._ph("encoded sensitive value", m.group(0)) if dec and self._plain(dec) else m.group(0)
        text = _B64.sub(enc, text)
        for s in sorted(self.secrets, key=len, reverse=True):
            if s in text:
                text = text.replace(s, self._ph("registered secret", s))
        for s in self.secrets:
            for frag in self._fragments(s):
                if frag in text:
                    text = text.replace(frag, self._ph("registered secret fragment", s))
        for kind, rx in self.rules.items():
            def repl(m, kind=kind):
                return self._ph(kind, m.group(0)) if _accept(kind, m.group(0)) else m.group(0)
            text = rx.sub(repl, text)
        return text

    def findings(self, text: str) -> list[str]:
        out = self._plain(text)
        # encoded forms: base64 / base64url spans, URL encoding, HTML entities
        for m in _B64.finditer(text):
            dec = _decode_b64(m.group(0))
            if dec:
                out += [f"base64-encoded {k}" for k in self._plain(dec)]
        if "%" in text:
            dec = urllib.parse.unquote(text)
            if dec != text:
                out += [f"url-encoded {k}" for k in set(self._plain(dec)) - set(self._plain(text))]
        if "&" in text:
            dec = html.unescape(text)
            if dec != text:
                out += [f"entity-encoded {k}" for k in set(self._plain(dec)) - set(self._plain(text))]
        # split tokens: whitespace, quotes, '+' concatenation and line continuations removed
        collapsed = re.sub(r"[\s\"'+\\]+", "", text)
        if collapsed != text:
            for kind in _SPLIT_KINDS:
                rx = self.rules.get(kind)
                if rx and rx.search(collapsed) and not rx.search(text):
                    out.append(f"split {kind}")
            for s in self.secrets:
                if s in collapsed and s not in text and not any(f in text for f in self._fragments(s)):
                    out.append("split registered secret")
        return sorted(set(out))

    def report(self) -> dict:
        return {"replacements": dict(sorted(self.counts.items())),
                "distinct_values": dict(sorted(Counter(k for k, _ in self.placeholders).items()))}


# --- export-format safety ------------------------------------------------------------------------
_ACTIVE_MARKUP = [
    ("script element", re.compile(r"<\s*script\b", re.I)),
    ("event handler attribute", re.compile(r"\son[a-z]+\s*=", re.I)),
    ("javascript url", re.compile(r"(?:java|vb)script\s*:", re.I)),
    ("embedded frame or object", re.compile(r"<\s*(?:iframe|frame|object|embed|foreignObject|applet)\b", re.I)),
    ("external reference", re.compile(r"(?:\b(?:href|src|xlink:href|action|formaction|poster|background)\s*=\s*[\"']?\s*(?:https?:)?//)"
                                      r"|(?:url\(\s*[\"']?\s*(?:https?:)?//)|@import", re.I)),
    ("data url in a link or frame", re.compile(r"\b(?:href|xlink:href|action|formaction)\s*=\s*[\"']?\s*data:|\bsrc\s*=\s*[\"']?\s*data:(?!image/(?:png|gif|jpeg|webp))", re.I)),
    ("meta refresh", re.compile(r"<\s*meta[^>]+http-equiv\s*=\s*[\"']?refresh", re.I)),
    ("base or form element", re.compile(r"<\s*(?:base|form)\b", re.I)),
    ("srcdoc attribute", re.compile(r"\bsrcdoc\s*=", re.I)),
    ("animation of a link attribute", re.compile(r"<\s*(?:animate|set)\b[^>]*attributeName\s*=\s*[\"']?(?:xlink:)?href", re.I)),
]
_SVG_META = re.compile(r"<\s*metadata\b|<\s*rdf:RDF\b|\bsodipodi:|\binkscape:", re.I)
_MD_ACTIVE = [
    ("script element", re.compile(r"<\s*script\b", re.I)),
    ("javascript url", re.compile(r"\]\(\s*(?:java|vb)script:", re.I)),
    ("external image", re.compile(r"!\[[^\]]*\]\(\s*(?:https?:)?//", re.I)),
    ("raw html event handler", re.compile(r"<[a-z][^>]*\son[a-z]+\s*=", re.I)),
    ("embedded frame or object", re.compile(r"<\s*(?:iframe|object|embed)\b", re.I)),
]
_FORMULA_START = ("=", "+", "-", "@", "\t", "\r", "|")
_NUMBER = re.compile(r"-?[0-9]+(\.[0-9]+)?([eE][-+]?[0-9]+)?")


def _formula(cell: str) -> bool:
    s = cell.lstrip("  ")
    if s[:1] in ("\t", "\r") or cell[:1] in ("\t", "\r"):
        return True
    return s[:1] in _FORMULA_START and not _NUMBER.fullmatch(s)


def csv_cell(value) -> str:
    """A CSV-safe text cell: a (possibly space-prefixed) formula start is neutralized with an apostrophe."""
    s = "" if value is None else str(value)
    return "'" + s if _formula(s) else s


def _csv_findings(text: str) -> list[str]:
    import csv
    out = []
    for row in csv.reader(io.StringIO(text)):
        for cell in row:
            if _formula(cell):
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


def _jpeg_findings(data: bytes) -> list[str]:
    if not data.startswith(b"\xff\xd8"):
        return ["jpeg signature invalid"]
    out = []
    head = data[:262144]
    if b"Exif\x00\x00" in head:
        out.append("jpeg exif metadata")
    if b"http://ns.adobe.com/xap/1.0/" in head:
        out.append("jpeg xmp metadata")
    if b"\xff\xfe" in head:
        out.append("jpeg comment segment")
    return out


def _pdf_findings(data: bytes) -> list[str]:
    out = []
    for marker, name in ((b"/JavaScript", "pdf javascript"), (b"/JS", "pdf javascript"), (b"/OpenAction", "pdf open action"),
                         (b"/AA", "pdf additional action"), (b"/Launch", "pdf launch action"), (b"/URI", "pdf external link"),
                         (b"/EmbeddedFile", "pdf embedded file"), (b"/Author", "pdf author metadata"),
                         (b"/Producer", "pdf producer metadata"), (b"<x:xmpmeta", "pdf xmp metadata")):
        if marker in data:
            out.append(name)
    return sorted(set(out))


class _Budget:
    def __init__(self):
        self.total = 0

    def take(self, n: int) -> bool:
        self.total += n
        return self.total <= MAX_TOTAL_BYTES


def _gunzip(data: bytes, limit: int) -> bytes | None:
    """Decompress at most `limit` bytes; None when the stream is larger (bomb guard)."""
    d = zlib.decompressobj(16 + zlib.MAX_WBITS)
    out = d.decompress(data, limit + 1)
    if len(out) > limit or d.unconsumed_tail:
        return None
    out += d.flush()
    return out if len(out) <= limit else None


def scan_bytes(name: str, data: bytes, sanitizer: Sanitizer | None = None, depth: int = 0, _budget: _Budget | None = None) -> list[dict]:
    """Findings for one artifact. `name` decides the format (extension). Never raises: a scan
    error becomes a finding (fail safe)."""
    try:
        return _scan(name, data, sanitizer or Sanitizer(), depth, _budget or _Budget())
    except Exception as exc:  # noqa: BLE001 - fail safe
        return [{"path": name, "kind": "scan error: sanitization not proven", "detail": f"{type(exc).__name__}"}]


def _scan(name: str, data: bytes, san: Sanitizer, depth: int, budget: _Budget) -> list[dict]:
    low = name.lower()
    out: list[dict] = []

    def add(kind, detail="", path=None):
        out.append({"path": path or name, "kind": kind, "detail": detail})

    if depth > MAX_DEPTH:
        add("archive nesting too deep")
        return out
    if len(data) > MAX_FILE_BYTES:
        add("file too large to verify")
        return out
    if low.endswith((".tar.gz", ".tgz", ".tar")):
        try:
            with tarfile.open(fileobj=io.BytesIO(data), mode="r:*") as tf:
                members = tf.getmembers()
                if len(members) > MAX_MEMBERS:
                    add("archive has too many members to verify")
                    return out
                for m in members:
                    mname = f"{name}!{m.name}"
                    if m.name.startswith("/") or ".." in Path(m.name).parts or re.match(r"^[A-Za-z]:", m.name):
                        add("archive path traversal", path=mname)
                    if m.issym() or m.islnk() or m.isdev() or m.isfifo():
                        add("archive link or special member", path=mname)
                    if m.uname or m.gname or m.uid or m.gid:
                        add("archive owner metadata", f"{m.uname or m.uid}", path=mname)
                    if m.isfile():
                        if m.size > MAX_FILE_BYTES or not budget.take(m.size):
                            add("decompression limit exceeded", path=mname)
                            return out
                        out.extend(_scan(mname, tf.extractfile(m).read(), san, depth + 1, budget))
        except (tarfile.TarError, EOFError, OSError, zlib.error) as exc:
            add("archive unreadable", type(exc).__name__)
        return out
    if low.endswith(".zip"):
        try:
            with zipfile.ZipFile(io.BytesIO(data)) as zf:
                infos = zf.infolist()
                if len(infos) > MAX_MEMBERS:
                    add("archive has too many members to verify")
                    return out
                for zi in infos:
                    mname = f"{name}!{zi.filename}"
                    if zi.filename.startswith(("/", "\\")) or ".." in re.split(r"[/\\]", zi.filename) or re.match(r"^[A-Za-z]:", zi.filename):
                        add("archive path traversal", path=mname)
                    if stat.S_ISLNK(zi.external_attr >> 16):
                        add("archive link or special member", path=mname)
                    if zi.flag_bits & 0x1:
                        add("encrypted archive member cannot be verified", path=mname)
                        continue
                    if zi.is_dir():
                        continue
                    if zi.file_size > MAX_FILE_BYTES or not budget.take(zi.file_size):
                        add("decompression limit exceeded", path=mname)
                        return out
                    with zf.open(zi) as fh:
                        content = fh.read(MAX_FILE_BYTES + 1)
                    if len(content) > MAX_FILE_BYTES:
                        add("decompression limit exceeded", path=mname)
                        return out
                    out.extend(_scan(mname, content, san, depth + 1, budget))
                if zf.comment:
                    add("zip comment metadata")
        except (zipfile.BadZipFile, EOFError, OSError, zlib.error, NotImplementedError) as exc:
            add("archive unreadable", type(exc).__name__)
        return out
    if low.endswith(".gz"):
        if len(data) > 9 and data[4:8] != b"\x00\x00\x00\x00":
            add("gzip timestamp metadata")
        if len(data) > 3 and data[3] & 0x08:
            add("gzip original filename metadata")
        if len(data) > 3 and data[3] & 0x10:
            add("gzip comment metadata")
        try:
            plain = _gunzip(data, min(MAX_FILE_BYTES, MAX_TOTAL_BYTES - budget.total))
        except (OSError, EOFError, zlib.error) as exc:
            add("gzip unreadable", type(exc).__name__)
            return out
        if plain is None or not budget.take(len(plain)):
            add("decompression limit exceeded")
            return out
        return out + _scan(name[:-3], plain, san, depth + 1, budget)
    if low.endswith(".png"):
        return [{"path": name, "kind": k, "detail": ""} for k in _png_findings(data)]
    if low.endswith((".jpg", ".jpeg")):
        return [{"path": name, "kind": k, "detail": ""} for k in _jpeg_findings(data)]
    if low.endswith(".pdf"):
        out = [{"path": name, "kind": k, "detail": ""} for k in _pdf_findings(data)]
        text = data.decode("latin-1")
    else:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            add("binary file of unknown format: sanitization not proven")
            return out
    for k in san.findings(text):
        add("sensitive value", k)
    if low.endswith((".html", ".htm", ".svg", ".xml", ".xhtml")):
        plain = html.unescape(text)
        for k, rx in _ACTIVE_MARKUP:
            if rx.search(text) or rx.search(plain):
                add("active or external content", k)
        if low.endswith(".svg") and _SVG_META.search(text):
            add("svg metadata element")
    if low.endswith(".md"):
        plain = html.unescape(text)
        for k, rx in _MD_ACTIVE:
            if rx.search(text) or rx.search(plain):
                add("active or external content", k)
    if low.endswith(".csv"):
        for k in sorted(set(_csv_findings(text))):
            add(k)
    return out


def scan_path(path: Path, sanitizer: Sanitizer | None = None, root: Path | None = None) -> list[dict]:
    """Scan a file or a directory tree without following symbolic links. Links and special files
    are findings."""
    path = Path(path)
    out: list[dict] = []

    def rel(p: Path) -> str:
        return str(p.relative_to(root)) if root else str(p)

    if path.is_symlink():
        return [{"path": rel(path), "kind": "symbolic link", "detail": ""}]
    if path.is_file():
        return scan_bytes(rel(path), path.read_bytes(), sanitizer)
    for dirpath, dirnames, filenames in os.walk(path, followlinks=False):
        dirnames.sort()
        for d in list(dirnames):
            if (Path(dirpath) / d).is_symlink():
                out.append({"path": rel(Path(dirpath) / d), "kind": "symbolic link", "detail": ""})
                dirnames.remove(d)
        for fn in sorted(filenames):
            f = Path(dirpath) / fn
            mode = os.lstat(f).st_mode
            if stat.S_ISLNK(mode):
                out.append({"path": rel(f), "kind": "symbolic link", "detail": ""})
            elif not stat.S_ISREG(mode):
                out.append({"path": rel(f), "kind": "special file", "detail": ""})
            else:
                out.extend(scan_bytes(rel(f), f.read_bytes(), sanitizer))
    return out
