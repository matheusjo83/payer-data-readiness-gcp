#!/usr/bin/env python3
"""EEF-20: sanitization of new GCP evidence before it is persisted (A-19.1 requirement; A-20).

The only way S-02B collectors write evidence meant for the public repository is
`EvidenceSanitizer.persist()`: sanitize, verify with independent detectors, then write atomically.
When sanitization cannot be guaranteed (unsupported type, depth or size limit, a residual match
after sanitization, a blob that decodes to sensitive text) nothing is written and
`SanitizationError` is raised. Recurrence prevention for EEF-17 (INC-2026-12-13-01/-02).

Policy (doc 38 §4):
- Replaced, with a pseudonym consistent within one run (`<ip-1>`, `<principal-2>`,
  `<operation-3>`, ...), so events stay correlatable without the original value: source IP
  addresses (globally routable IPv4/IPv6), IAM principals (user and service-account e-mails),
  operation names, random resource ids (UUID shape), opaque page tokens.
- Replaced by a fixed placeholder: tokens and credential fragments (OAuth, JWT, API keys, HMAC
  ids, PEM blocks, Bearer values), sensitive URL query strings and signed URLs, service URLs
  (`*.run.app`, Cloud Functions), project numbers, billing account ids, Cloud SQL connection names,
  local user paths, HTTP header values outside a short allowlist.
- Kept: numbers, booleans, null, timestamps, units, metric types, API method names, HTTP status
  codes, resource types, regions and zones, private/reserved IP ranges, Google API hostnames,
  existing placeholders, SHA-1/SHA-256 hex digests, DuckLake synthetic file names
  (`ducklake-<uuid>.parquet`, random names of synthetic data).
- Dropped (value replaced): keys that only carry secrets (authorization, cookie, password,
  token, private_key, ...). Raw responses are never persisted by the collectors; this class is
  the last line, not the only one.

The pseudonym map lives in memory only and is never written. Repository files are scanned by
`tests/test_eef20_sanitizer.py` with `findings()` (EEF-17 regression). Offline; no cloud call;
no change to the EEF kit 1.0.0 (its core sanitizer and the GCP pattern pack are reused, read-only,
as independent verifiers).
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import json
import os
import re
import sys
import tempfile
from collections import Counter
from pathlib import Path

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from tools.security.patterns import DETECT  # noqa: E402

POLICY_VERSION = "1.0"
MAX_DEPTH = 32
MAX_STRING = 1_000_000
MAX_NODES = 200_000


class SanitizationError(RuntimeError):
    """Raised when evidence cannot be proven clean; nothing is written."""


_UUID = r"[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"

SECRET_KEYS = frozenset({"authorization", "proxy-authorization", "cookie", "set-cookie", "password", "passwd", "secret",
                         "client_secret", "private_key", "private_key_id", "access_token", "refresh_token", "id_token", "token",
                         "bearer_token", "api_key", "apikey", "x-goog-iam-authorization-token", "x-goog-api-key", "signature",
                         "credential", "credentials", "session_token"})
HEADER_CONTAINERS = frozenset({"headers", "request_headers", "response_headers", "httpheaders"})
SAFE_HEADERS = frozenset({"content-type", "content-length", "date", "retry-after", "cache-control", "vary", "server",
                          "x-content-type-options", "transfer-encoding"})
# keys whose string values identify a network source or a principal even without a recognisable shape
PSEUDONYM_KEYS = {"callerip": "ip", "remoteip": "ip", "serverip": "ip", "sourceip": "ip", "clientip": "ip",
                  "principalemail": "principal", "principalsubject": "principal", "serviceaccountdelegationinfo": None,
                  "member": None, "nextpagetoken": "page-token", "pagetoken": "page-token", "insertid": "log-entry"}
DROP_SUBTREE_KEYS = frozenset({"calleruseragent", "callersupplieduseragent", "callernetwork", "destinationattributes"})

_PH = re.compile(r"^<[a-z0-9][a-z0-9-]*>$")

# ordered: credentials first (whole values), then URLs, then identifiers
CREDENTIALS = [
    ("pem private key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----(?:.*?-----END [A-Z ]*PRIVATE KEY-----|.*)", re.S)),
    ("bearer value", re.compile(r"(?i)(?<=bearer )[A-Za-z0-9._~+/=-]{8,}")),
    ("oauth token", re.compile(r"\bya29\.[0-9A-Za-z._-]{10,}")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}")),
    ("api key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("hmac id", re.compile(r"\bGOOG1[0-9A-Z]{20,}\b")),
    ("github token", re.compile(r"\b(?:ghp|gho|ghs|ghu|github_pat)_[A-Za-z0-9_]{20,}")),
    ("aws key id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    ("credential assignment", re.compile(r"(?i)(?<=password=)[^\s&\"'<]{4,}|(?<=passwd=)[^\s&\"'<]{4,}|(?<=secret=)[^\s&\"'<]{4,}"
                                         r"|(?<=token=)[^\s&\"'<]{4,}|(?<=api_key=)[^\s&\"'<]{4,}|(?<=apikey=)[^\s&\"'<]{4,}")),
]
URL_QUERY = re.compile(r"(?i)(https?://[^\s\"'?#<>]+)\?([^\s\"'#<>]*)")
SENSITIVE_QUERY = re.compile(r"(?i)(?:^|&)(x-goog-signature|x-goog-credential|signature|sig|access_token|token|key|api_key|"
                             r"x-amz-signature|x-amz-credential|code|state|pagetoken)=")
SERVICE_URL = re.compile(r"\b[a-z0-9-]+(?:-[a-z0-9]{10}-[a-z]{2})?\.a\.run\.app\b|\b[a-z0-9-]+\.run\.app\b|\b[a-z0-9-]+\.cloudfunctions\.net\b")

IDENTIFIERS = [  # (kind, regex, pseudonym kind or fixed placeholder, group to replace)
    ("operation id", re.compile(r"(operations/create_project\.global\.)(\d+)"), "operation", 2),
    ("operation id", re.compile(r"(operations/acat\.p2-[^/\s\"'\]\\]+?-)(" + _UUID + ")"), "operation", 2),
    ("operation id", re.compile(r"(kind: sql#operation\\nname: )(" + _UUID + ")"), "operation", 2),
    ("operation id", re.compile(r"(operations/)((?!<|create_project\.global\.|acat\.p2-)[A-Za-z0-9_.-]{16,})(?![A-Za-z0-9_.<-])"), "operation", 2),
    ("service account", re.compile(r"\b[a-z0-9][a-z0-9-]{0,62}@(?:[a-z][a-z0-9-]{4,28}[a-z0-9]\.iam|developer|cloudservices|"
                                   r"cloudbuild|gcp-sa-[a-z0-9-]+\.iam)\.gserviceaccount\.com\b"), "service-account", 0),
    ("e-mail", re.compile(r"\b[A-Za-z0-9._%+-]+@(?!(?:example\.(?:com|org|net)|users\.noreply\.github\.com|anthropic\.com)\b)"
                          r"(?![A-Za-z0-9.-]*\.(?:invalid|test|example)(?![A-Za-z0-9.-]))[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), "principal", 0),
    ("billing account", re.compile(r"\b[0-9A-F]{6}-[0-9A-F]{6}-[0-9A-F]{6}\b"), "<billing-account>", 0),
    ("sql connection name", DETECT["Cloud SQL connection name"], "<sql-connection>", 0),
    ("project number", re.compile(r"(?<=projects/)(?!(\d)\1+(?![0-9]))[0-9]{6,}(?![0-9])"), "<project-number>", 0),
    ("project number", re.compile(r"(?<![0-9A-Za-z.])(?!(\d)\1{11}(?![0-9]))[0-9]{12}(?![0-9A-Za-z])"), "<project-number>", 0),
    ("resource uuid", re.compile(r"(?<![0-9A-Za-z])(?<!ducklake-)" + _UUID + r"(?![0-9A-Za-z])"), "resource-id", 0),
    ("local path", re.compile(r"(?<![\w.])/(?:home|Users)/[A-Za-z0-9_.-]+/"), "<local-path>/", 0),
]
_IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
_IPV6 = re.compile(r"(?<![0-9A-Za-z:])((?:[0-9A-Fa-f]{1,4}:){2,7}[0-9A-Fa-f]{1,4}|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4})(?![0-9A-Za-z:])")
_B64 = re.compile(r"(?<![A-Za-z0-9+/_=-])[A-Za-z0-9+/_-]{24,}={0,2}(?![A-Za-z0-9+/_=-])")
_HEX_DIGEST = re.compile(r"^(?:[0-9a-f]{40}|[0-9a-f]{64})$")


def _global_ip(s: str) -> bool:
    try:
        ip = ipaddress.ip_address(s)
    except ValueError:
        return False
    return ip.is_global


def _decode_b64(span: str) -> str | None:
    if _HEX_DIGEST.match(span) or span.isdigit() or span.isalpha():
        return None
    for dec in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            raw = dec(span + "=" * (-len(span) % 4))
        except (binascii.Error, ValueError):
            continue
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError:
            continue
        if text and sum(c.isprintable() or c in "\n\r\t" for c in text) / len(text) > 0.95:
            return text
    return None


_DUCKLAKE = re.compile(r"ducklake-" + _UUID)


def _mask_allowed(text: str) -> str:
    """Hide the values the policy keeps (DuckLake synthetic names, private or reserved IP addresses)
    before the stricter kit verifier runs, so it still checks everything else independently."""
    text = _DUCKLAKE.sub("ducklake-synthetic-name", text)
    text = _IPV4.sub(lambda m: m.group(0) if _global_ip(m.group(1)) else "non-global-address", text)
    return _IPV6.sub(lambda m: m.group(0) if _global_ip(m.group(1)) else "non-global-address", text)


class EvidenceSanitizer:
    def __init__(self, secrets: list[str] | None = None):
        self._pseudo: dict[tuple[str, str], str] = {}
        self._next: Counter = Counter()
        self.counts: Counter = Counter()
        self._secrets = sorted({s for s in (secrets or []) if s and len(s) >= 8}, key=len, reverse=True)
        self._nodes = 0

    # -- pseudonyms ------------------------------------------------------------------------------
    def pseudonym(self, kind: str, value: str) -> str:
        key = (kind, value)
        if key not in self._pseudo:
            self._next[kind] += 1
            self._pseudo[key] = f"<{kind}-{self._next[kind]}>"
        return self._pseudo[key]

    def add_secret(self, value: str) -> None:
        if value and len(value) >= 8:
            self._secrets = sorted(set(self._secrets) | {value}, key=len, reverse=True)

    # -- text ------------------------------------------------------------------------------------
    def text(self, s: str, _depth: int = 0) -> str:
        if len(s) > MAX_STRING:
            raise SanitizationError(f"string of {len(s)} characters exceeds the {MAX_STRING} limit")
        if _PH.match(s):
            return s
        for sec in self._secrets:
            if sec in s:
                s = s.replace(sec, "<redacted-secret>")
                self.counts["known secret"] += 1
        # JSON carried inside a string (gcloud stderr, error payloads): sanitize structurally
        st = s.strip()
        if st[:1] in "{[" and st[-1:] in "}]" and _depth < 4:
            try:
                inner = json.loads(st)
            except ValueError:
                inner = None
            if isinstance(inner, (dict, list)):
                return json.dumps(self._walk(inner, _depth + 1), ensure_ascii=False)
        for kind, rx in CREDENTIALS:
            s, n = rx.subn("<redacted-credential>", s)
            if n:
                self.counts[kind] += n

        def q(m: re.Match) -> str:
            if SENSITIVE_QUERY.search(m.group(2)):
                self.counts["sensitive url query"] += 1
                return m.group(1) + "?<redacted-query>"
            return m.group(0)
        s = URL_QUERY.sub(q, s)
        s, n = SERVICE_URL.subn("<service-url>", s)
        if n:
            self.counts["service url"] += n
        for kind, rx, target, grp in IDENTIFIERS:
            def rep(m: re.Match, kind=kind, target=target, grp=grp) -> str:
                val = m.group(grp)
                if _PH.match(val):
                    return m.group(0)
                self.counts[kind] += 1
                new = target if target.startswith("<") else self.pseudonym(target, val)
                return m.group(0)[: m.start(grp) - m.start(0)] + new + m.group(0)[m.end(grp) - m.start(0):]
            s = rx.sub(rep, s)

        def ip(m: re.Match) -> str:
            if _global_ip(m.group(1)):
                self.counts["ip address"] += 1
                return self.pseudonym("ip", m.group(1))
            return m.group(0)
        s = _IPV4.sub(ip, s)
        s = _IPV6.sub(ip, s)

        def b64(m: re.Match) -> str:
            span = m.group(0)
            dec = _decode_b64(span)
            if dec is None:
                return span
            if self.findings_text(dec) or self.text_changes(dec, _depth):
                self.counts["encoded sensitive data"] += 1
                return "<redacted-encoded>"
            return span
        if _depth < 2:
            s = _B64.sub(b64, s)
        return s

    def text_changes(self, s: str, depth: int) -> bool:
        probe = EvidenceSanitizer(self._secrets)
        return probe.text(s, depth + 1) != s

    # -- structures ------------------------------------------------------------------------------
    def _walk(self, o, depth: int = 0, key: str | None = None):
        self._nodes += 1
        if self._nodes > MAX_NODES:
            raise SanitizationError(f"more than {MAX_NODES} nodes: refusing to persist")
        if depth > MAX_DEPTH:
            raise SanitizationError(f"nesting deeper than {MAX_DEPTH}: refusing to persist")
        k = (key or "").lower()
        if o is None or isinstance(o, bool) or isinstance(o, (int, float)):
            return o
        if isinstance(o, str):
            if k in SECRET_KEYS:
                self.counts["secret field"] += 1
                return "<redacted>"
            pk = PSEUDONYM_KEYS.get(k.replace("_", ""))
            if pk and o and not _PH.match(o):
                self.counts[f"{pk} field"] += 1
                return self.pseudonym(pk, o)
            return self.text(o, depth)
        if isinstance(o, dict):
            out = {}
            headers = k in HEADER_CONTAINERS
            for kk, v in o.items():
                if not isinstance(kk, str):
                    raise SanitizationError("non-string mapping key: refusing to persist")
                lk = kk.lower()
                if lk.replace("_", "") in DROP_SUBTREE_KEYS:
                    self.counts["dropped field"] += 1
                    out[kk] = "<redacted>"
                    continue
                if headers and lk not in SAFE_HEADERS:
                    self.counts["http header"] += 1
                    out[self.text(kk, depth)] = "<redacted-header>"
                    continue
                out[self.text(kk, depth)] = self._walk(v, depth + 1, kk)
            return out
        if isinstance(o, (list, tuple)):
            return [self._walk(v, depth + 1, key) for v in o]
        raise SanitizationError(f"unsupported type {type(o).__name__}: refusing to persist")

    def sanitize(self, obj):
        self._nodes = 0
        return self._walk(obj)

    # -- independent verification ----------------------------------------------------------------
    def findings_text(self, text: str) -> list[str]:
        """Kinds still present in text (no values). Independent of the replacement code path where
        possible: the repository DETECT rules and the kit's core sanitizer with the GCP pack."""
        kinds = set()
        for sec in self._secrets:
            if sec in text:
                kinds.add("known secret")
        for kind, rx in DETECT.items():
            if kind == "e-mail address":
                continue  # checked below with the same allowances as replacement
            if rx.search(text):
                kinds.add(kind)
        for kind, rx in CREDENTIALS:
            if rx.search(text):
                kinds.add(kind)
        for kind, rx, target, grp in IDENTIFIERS:
            for m in rx.finditer(text):
                if not _PH.match(m.group(grp)):
                    kinds.add(kind)
                    break
        if any(_global_ip(m.group(1)) for m in _IPV4.finditer(text)) or any(_global_ip(m.group(1)) for m in _IPV6.finditer(text)):
            kinds.add("ip address")
        for m in URL_QUERY.finditer(text):
            if SENSITIVE_QUERY.search(m.group(2)):
                kinds.add("sensitive url query")
        if SERVICE_URL.search(text):
            kinds.add("service url")
        return sorted(kinds)

    def findings(self, obj) -> list[str]:
        text = obj if isinstance(obj, str) else json.dumps(obj, ensure_ascii=False)
        kinds = set(self.findings_text(text))
        try:
            from eef.core.sanitize import Sanitizer
            from eef.providers.gcp.patterns import PACK
            for f in Sanitizer(packs=[PACK]).findings(_mask_allowed(text)):
                kinds.add(f"kit: {f}")
        except ImportError:  # pragma: no cover - the kit is vendored in this repository
            kinds.add("kit verifier unavailable")
        return sorted(kinds)

    # -- the only writer -------------------------------------------------------------------------
    def persist(self, obj, path: Path | str) -> dict:
        clean = self.sanitize(obj)
        left = self.findings(clean)
        if left:
            raise SanitizationError(f"residual sensitive kinds after sanitization: {left}; nothing written")
        text = json.dumps(clean, indent=1, sort_keys=True, ensure_ascii=False) + "\n"
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=p.parent, prefix=f".{p.name}.", suffix=".tmp")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                fh.write(text)
            os.replace(tmp, p)
        except BaseException:
            Path(tmp).unlink(missing_ok=True)
            raise
        return self.report()

    def report(self) -> dict:
        """Counts per kind and pseudonym counts only; never values, never the pseudonym map."""
        return {"policy": f"eef-20/{POLICY_VERSION}", "replacements": dict(sorted(self.counts.items())),
                "pseudonyms": dict(sorted(self._next.items()))}


def scan_file(path: Path) -> list[str]:
    """Kinds found in a repository file (EEF-17 regression; no values)."""
    return EvidenceSanitizer().findings_text(Path(path).read_text(errors="replace"))
