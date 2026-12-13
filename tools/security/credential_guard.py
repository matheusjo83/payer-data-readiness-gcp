"""Credential guard (A-10 §4; incident INC-2026-12-11-02, doc 31).

Controls added after a fragment of an (expired) access token was shown while a DuckDB HTTP debug
log was inspected during S-01:

- known secret values are tracked in memory only; text is checked for the exact value, for any
  fragment of at least `min_fragment` characters of it, and for credential *shapes* (OAuth access
  tokens, `Authorization`/`Bearer` headers, `access_token=` parameters) even when the value is
  unknown;
- `redact()` replaces all of them; `safe_text()` redacts and then re-checks, raising if anything
  remains (used before printing, raising, or persisting);
- `check_sql()` refuses SQL that turns on DuckDB HTTP logging (it records request headers,
  including `Authorization`, in clear: S-01 finding), unless the caller passes `allow_http_log`
  and the log only ever goes through `safe_text()` before reaching disk;
- `scan_paths()` checks files (plain and `.gz`) such as logs, temporary files, dumps and traces;
- `scan_process()` checks a running process's command line and environment (Linux `/proc`).

Passing tokens on stdin (as S-01 does) keeps them out of argv and the environment, but it is not a
guarantee by itself: anything the process prints, logs or dumps still has to be checked here.
No message produced by this module contains a secret or a fragment of one.
"""

from __future__ import annotations

import base64
import gzip
import re
import urllib.parse
from pathlib import Path

SHAPES = {
    "oauth-access-token": re.compile(r"\bya29\.[0-9A-Za-z_.-]{8,}"),
    "authorization-header": re.compile(r"(?i)\bauthorization\b\s*[=:]\s*(?:bearer|basic)\s+[^\s,;'\"}]{8,}"),
    "bearer-value": re.compile(r"(?i)\bbearer\s+[0-9A-Za-z_.~+/-]{16,}=*"),
    "access-token-parameter": re.compile(r"(?i)\b(?:access_token|id_token|refresh_token)\s*[=:]\s*['\"]?[0-9A-Za-z_.~+/-]{12,}"),
    "bearer-secret-sql": re.compile(r"(?i)\bBEARER_TOKEN\s+'[^']{8,}'"),
}
HTTP_LOG_SQL = re.compile(r"(?i)enable_logging\s*\(\s*(?:\[[^\]]*)?['\"]?http|enable_http_logging|http_logging_output")
# A-11 §7: after removing comments, quotes and whitespace, any of these names refuses the SQL.
# Broader than HTTP on purpose: `enable_logging()` without arguments, a lower `logging_level`, or a
# change of `enabled_log_types`/`logging_storage` can also start recording HTTP requests.
LOGGING_NAMES = ("enable_logging", "enable_http_logging", "http_logging_output", "logging_level",
                 "enabled_log_types", "logging_storage", "logging_mode", "enable_http_metadata_cache_logging")
_SQL_COMMENT = re.compile(r"/\*.*?\*/|--[^\n]*", re.S)


def _normalize_sql(sql: str) -> str:
    return re.sub(r"[\s\"`']+", "", _SQL_COMMENT.sub("", sql)).lower()
PLACEHOLDER = "<credential-redacted>"


class CredentialExposure(RuntimeError):
    """Raised when text still contains credential material after redaction. Never carries it."""


class Guard:
    def __init__(self, secrets=(), min_fragment: int = 12):
        if min_fragment < 8:
            raise ValueError("fragments shorter than 8 characters give false positives")
        self.min_fragment = min_fragment
        self._secrets: list[str] = []
        for s in secrets:
            self.add(s)

    def add(self, secret: str) -> None:
        """Tracks the value and its common encodings (percent, base64 standard and URL-safe at the
        three byte alignments), compared case-insensitively. Not universal: a value split into
        pieces shorter than `min_fragment`, or encoded otherwise, is not recognised."""
        if not secret or len(secret) < self.min_fragment:
            return
        variants = {secret, urllib.parse.quote(secret, safe="")}
        raw = secret.encode()
        for off in range(3):
            for enc in (base64.b64encode, base64.urlsafe_b64encode):
                v = enc(raw[off:]).decode().rstrip("=")
                v = v[2:] if off else v  # the first characters depend on the preceding bytes
                variants.add(v[: len(v) - 4])  # the last characters depend on the following bytes
        for v in variants:
            v = v.lower()
            if len(v) >= self.min_fragment and v not in self._secrets:
                self._secrets.append(v)

    # --- detection ---------------------------------------------------------------------------------
    def _secret_spans(self, text: str) -> list[tuple[int, int]]:
        text = text.lower()  # ASCII-length-preserving for the token alphabets
        spans = []
        k = self.min_fragment
        for s in self._secrets:
            start = 0
            while True:  # exact occurrences first (fast path)
                i = text.find(s, start)
                if i < 0:
                    break
                spans.append((i, i + len(s)))
                start = i + 1
            for j in range(0, len(s) - k + 1):
                w = s[j:j + k]
                pos = text.find(w)
                while pos >= 0:
                    spans.append((pos, pos + k))
                    pos = text.find(w, pos + 1)
        return spans

    def findings(self, text: str) -> list[str]:
        """Kinds found ("secret", "secret-fragment", or a shape name). Never the values."""
        kinds = []
        low = text.lower()
        for s in self._secrets:
            if s in low:
                kinds.append("secret")
                break
        else:
            if self._secret_spans(text):
                kinds.append("secret-fragment")
        kinds += [name for name, rx in SHAPES.items() if rx.search(text)]
        return kinds

    # --- redaction ---------------------------------------------------------------------------------
    def redact(self, text: str) -> str:
        spans = self._secret_spans(text)
        for rx in SHAPES.values():
            spans += [(m.start(), m.end()) for m in rx.finditer(text)]
        if not spans:
            return text
        spans.sort()
        merged = [list(spans[0])]
        for a, b in spans[1:]:
            if a <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], b)
            else:
                merged.append([a, b])
        out, last = [], 0
        for a, b in merged:
            out += [text[last:a], PLACEHOLDER]
            last = b
        out.append(text[last:])
        return "".join(out)

    def safe_text(self, text: str) -> str:
        """Redact, then verify; raise (without the content) if anything is left."""
        red = self.redact(text)
        left = [k for k in self.findings(red)]
        if left:
            raise CredentialExposure(f"credential material left after redaction: {sorted(set(left))}")
        return red

    def safe_exception(self, exc: BaseException) -> str:
        return f"{type(exc).__name__}: {self.safe_text(str(exc))}"

    def safe_write(self, path: Path, text: str, mode: str = "w") -> None:
        """The only way a log is persisted: redacted and verified first, file mode 600."""
        clean = self.safe_text(text)
        p = Path(path)
        with open(p, mode, encoding="utf-8") as fh:
            fh.write(clean)
        p.chmod(0o600)

    # --- SQL, files, processes --------------------------------------------------------------------
    @staticmethod
    def check_sql(sql: str, allow_http_log: bool = False) -> None:
        """Refuses SQL touching DuckDB logging (comments, quotes, case, whitespace and multiple
        statements included). Fails closed: a string literal naming one of these settings is
        refused too."""
        if allow_http_log:
            return
        norm = _normalize_sql(sql)
        if HTTP_LOG_SQL.search(sql) or any(n in norm for n in LOGGING_NAMES):
            raise CredentialExposure("SQL changing DuckDB logging refused: HTTP logs record Authorization headers")

    def scan_paths(self, paths) -> list[tuple[str, list[str]]]:
        hits = []
        for root in paths:
            root = Path(root)
            files = [root] if root.is_file() else sorted(p for p in root.rglob("*") if p.is_file()) if root.exists() else []
            for f in files:
                data = f.read_bytes()
                if f.name.endswith(".gz"):
                    try:
                        data = gzip.decompress(data)
                    except OSError:
                        pass
                kinds = self.findings(data.decode("utf-8", errors="replace"))
                if kinds:
                    hits.append((str(f), kinds))
        return hits

    def scan_process(self, pid: int) -> dict:
        out = {}
        for part in ("cmdline", "environ"):
            try:
                raw = Path(f"/proc/{pid}/{part}").read_bytes().replace(b"\0", b"\n").decode("utf-8", errors="replace")
            except OSError:
                out[part] = None  # not readable (process gone or other user): unknown, not clean
                continue
            out[part] = self.findings(raw)
        return out
