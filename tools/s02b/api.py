"""EEF-19: a bounded, read-only Google API client for S-02B evidence collection (A-20; offline).

Only simulated transports exist in this repository. `LiveTransport` refuses to be built: live
collection needs G-14 (doc 05). Tests and the rehearsal use `ScriptedTransport`, which never
touches the network.

Robustness rules (doc 38 §3):
- every call has a per-attempt timeout bounded by the collector deadline; nothing waits past it;
- retries are bounded (attempts and deadline), only for 429, 5xx, transport timeouts,
  connection errors and incomplete bodies; backoff is exponential, capped, with bounded jitter and
  honours Retry-After up to the cap;
- 401 (authentication), 403 (authorization) and 404 (not found) are never retried and keep their
  class: a collection failure is never read as "no resource" and never as zero;
- pagination follows nextPageToken with page and item limits; a repeated token is an incomplete
  listing, a limit hit is a truncated one (`complete: False`);
- cancellation (an Event) and the deadline are checked before every attempt and during backoff.

Only GET-like read methods are allowed: a method outside READ_METHODS raises before any call.
"""

from __future__ import annotations

import random
import threading
import time
from dataclasses import dataclass, field
from typing import Callable, Protocol

READ_METHODS = frozenset({"GET"})
RETRY_STATUSES = frozenset({429, 500, 502, 503, 504})

AUTH, AUTHZ, NOT_FOUND, RATE_LIMITED, SERVER, INFRA, INCOMPLETE, CANCELLED, DEADLINE, CLIENT = (
    "authentication", "authorization", "not_found", "rate_limited", "server_error", "infrastructure", "incomplete",
    "cancelled", "deadline", "client_error")
ERROR_KINDS = (AUTH, AUTHZ, NOT_FOUND, RATE_LIMITED, SERVER, INFRA, INCOMPLETE, CANCELLED, DEADLINE, CLIENT)


class LiveCollectionNotAuthorized(RuntimeError):
    pass


class ApiError(RuntimeError):
    def __init__(self, kind: str, status: int | None = None, method: str = "", attempts: int = 0, detail: str = ""):
        super().__init__(f"{kind}" + (f" (HTTP {status})" if status else "") + (f" {method}" if method else ""))
        self.kind, self.status, self.method, self.attempts, self.detail = kind, status, method, attempts, detail

    def as_dict(self) -> dict:
        # detail is a short fixed description, never a response body
        return {"kind": self.kind, "status": self.status, "method": self.method, "attempts": self.attempts}


@dataclass
class Response:
    status: int
    body: object = None
    headers: dict = field(default_factory=dict)


class Transport(Protocol):
    def request(self, method: str, url: str, params: dict, timeout_s: float) -> Response: ...


class LiveTransport:
    """Placeholder for the authenticated transport. Building it is refused until G-14."""

    def __init__(self, *a, **k):
        raise LiveCollectionNotAuthorized("live Google API collection needs G-14 (docs/05-approvals.md); A-20 is offline only")


class ScriptedTransport:
    """Offline transport: answers from a script keyed by (method, url) or a callable. Records the
    calls (method, url, page token present) for assertions; never records credentials."""

    def __init__(self, script: dict | Callable | None = None, clock: "Clock | None" = None):
        self.script = script or {}
        self.calls: list[tuple[str, str, bool]] = []
        self.clock = clock

    def request(self, method: str, url: str, params: dict, timeout_s: float) -> Response:
        self.calls.append((method, url, bool(params.get("pageToken"))))
        if callable(self.script):
            out = self.script(method, url, dict(params), timeout_s)
        else:
            seq = self.script.get((method, url))
            if seq is None:
                return Response(404, {"error": {"code": 404, "status": "NOT_FOUND"}})
            out = seq.pop(0) if isinstance(seq, list) and len(seq) > 1 else (seq[0] if isinstance(seq, list) else seq)
        if isinstance(out, BaseException):
            raise out
        if isinstance(out, tuple) and out and out[0] == "sleep":   # ("sleep", seconds, response): a slow server
            if self.clock is not None:
                self.clock.sleep(min(out[1], timeout_s))
                if out[1] > timeout_s:
                    raise TimeoutError("simulated server slower than the attempt timeout")
            return out[2]
        return out


@dataclass
class Clock:
    monotonic: Callable[[], float] = time.monotonic
    sleep: Callable[[float], None] = time.sleep


class FakeClock(Clock):
    """Deterministic clock for tests and the rehearsal: sleep advances time instantly."""

    def __init__(self, t: float = 0.0):
        self.t = t
        super().__init__(monotonic=lambda: self.t, sleep=self._sleep)

    def _sleep(self, s: float) -> None:
        self.t += max(0.0, s)


@dataclass(frozen=True)
class Policy:
    timeout_s: float = 10.0
    max_attempts: int = 4
    backoff_base_s: float = 0.5
    backoff_max_s: float = 8.0
    jitter_fraction: float = 0.2
    max_pages: int = 50
    max_items: int = 5000


class ApiClient:
    def __init__(self, transport: Transport, deadline_s: float, policy: Policy = Policy(), clock: Clock | None = None,
                 cancel: threading.Event | None = None, rng: random.Random | None = None):
        self.t = transport
        self.p = policy
        self.clock = clock or Clock()
        self.end = self.clock.monotonic() + deadline_s
        self.cancel = cancel or threading.Event()
        self.rng = rng or random.Random(0)
        self.attempts = 0

    def remaining(self) -> float:
        return self.end - self.clock.monotonic()

    def _check(self, method: str, attempts: int) -> None:
        if self.cancel.is_set():
            raise ApiError(CANCELLED, method=method, attempts=attempts)
        if self.remaining() <= 0:
            raise ApiError(DEADLINE, method=method, attempts=attempts)

    def _backoff(self, n: int, retry_after: float | None) -> float:
        base = min(self.p.backoff_max_s, self.p.backoff_base_s * (2 ** (n - 1)))
        if retry_after is not None:
            base = min(self.p.backoff_max_s, max(base, retry_after))
        return base * (1 + self.rng.uniform(-self.p.jitter_fraction, self.p.jitter_fraction))

    def _sleep(self, s: float, method: str, attempts: int) -> None:
        left = s
        while left > 0:
            self._check(method, attempts)
            step = min(left, 0.5, max(self.remaining(), 0.0))
            if step <= 0:
                break
            self.clock.sleep(step)
            left -= step
        self._check(method, attempts)

    def get(self, url: str, params: dict | None = None, api_method: str = "", http_method: str = "GET") -> dict:
        if http_method not in READ_METHODS:
            raise ApiError(CLIENT, method=api_method, detail="write methods are not allowed in evidence collection")
        params = dict(params or {})
        last: ApiError | None = None
        for n in range(1, self.p.max_attempts + 1):
            self._check(api_method, n - 1)
            self.attempts += 1
            wait = min(self.p.timeout_s, self.remaining())
            retry_after = None
            try:
                r = self.t.request(http_method, url, params, wait)
            except (TimeoutError, ConnectionError, OSError) as exc:
                last = ApiError(INFRA, method=api_method, attempts=n, detail=type(exc).__name__)
            else:
                if r.status == 200:
                    if isinstance(r.body, dict):
                        return r.body
                    last = ApiError(INCOMPLETE, 200, api_method, n, "body is not a JSON object")
                elif r.status == 401:
                    raise ApiError(AUTH, 401, api_method, n)
                elif r.status == 403:
                    raise ApiError(AUTHZ, 403, api_method, n)
                elif r.status == 404:
                    raise ApiError(NOT_FOUND, 404, api_method, n)
                elif r.status in RETRY_STATUSES:
                    last = ApiError(RATE_LIMITED if r.status == 429 else SERVER, r.status, api_method, n)
                    ra = (r.headers or {}).get("Retry-After") or (r.headers or {}).get("retry-after")
                    try:
                        retry_after = float(ra) if ra is not None else None
                    except ValueError:
                        retry_after = None
                else:
                    raise ApiError(CLIENT, r.status, api_method, n)
            if n < self.p.max_attempts:
                self._sleep(self._backoff(n, retry_after), api_method, n)
        assert last is not None
        last.attempts = self.p.max_attempts
        raise last

    def list(self, url: str, items_key: str, params: dict | None = None, api_method: str = "") -> tuple[list, dict]:
        """All pages within the limits. Returns (items, meta). meta.complete is False when a limit
        was hit or a page token repeated; the items gathered so far are kept and labelled."""
        params = dict(params or {})
        items: list = []
        seen: set[str] = set()
        meta = {"pages": 0, "complete": True, "truncated": False, "reason": None}
        while True:
            body = self.get(url, params, api_method)
            meta["pages"] += 1
            page = body.get(items_key)
            if page is not None and not isinstance(page, list):
                raise ApiError(INCOMPLETE, 200, api_method, detail=f"{items_key} is not a list")
            items.extend(page or [])   # Google APIs omit an empty list: absent key = empty page, the call succeeded
            token = body.get("nextPageToken")
            if len(items) >= self.p.max_items:
                del items[self.p.max_items:]
                meta.update(complete=False, truncated=True, reason=f"item limit {self.p.max_items}")
                break
            if not token:
                break
            if token in seen:
                meta.update(complete=False, reason="repeated page token (listing incomplete)")
                break
            seen.add(token)
            if meta["pages"] >= self.p.max_pages:
                meta.update(complete=False, truncated=True, reason=f"page limit {self.p.max_pages}")
                break
            params["pageToken"] = token
        return items, meta
