"""Short-lived credential renewal for DuckDB/DuckLake statements (A-10 §6; S-01 results, doc 28 §9).

What S-01 measured and what this module does about it:
- a statement cannot be renewed mid-flight: a token expiring inside a statement fails it. So
  renewal happens **before** each statement, and a statement whose estimate does not fit inside a
  fresh token's life (with margins) is refused: it must be split (`StatementTooLong`);
- Cloud Storage kept accepting a token for about 20 s after `exp`. That tolerance is **never**
  used: the required remaining life is computed against the nominal `exp`, minus clock skew;
- `CREATE OR REPLACE SECRET` on the same connection works between statements. A failure while
  replacing the secret leaves the connection in an unknown state: it is marked unusable and the
  caller reconnects (`SecretUpdateFailed`);
- HTTP 401 was identical for expired and invalid tokens: a 401 is `auth-rejected`, never
  "expired". After one renewal, a second 401 is a failure, not a loop;
- a failed statement may leave orphan files and incomplete multipart uploads (S-01 cases 7, 8, 17):
  callers schedule the multipart cleanup (`pdr_lifecycle.multipart`) for the run's prefix;
- an ambiguous outcome (connection reset, timeout, 5xx) during a commit is not retried blindly:
  `reconcile()` decides whether it committed (A-07: no automatic re-run on ambiguity).
No permanent key is involved: the source is the metadata server on Cloud Run or impersonation.
"""

from __future__ import annotations

import threading
import time
from dataclasses import dataclass
from typing import Callable

OK, RETRIED, FAILED, NEEDS_RECONCILIATION = "ok", "ok-after-retry", "failed", "needs_reconciliation"


@dataclass(frozen=True)
class Token:
    value: str
    expires_at: float  # epoch seconds, nominal exp from the issuer

    def __repr__(self) -> str:  # never print the value
        return f"Token(expires_at={self.expires_at})"


@dataclass(frozen=True)
class Policy:
    margin_s: float = 300.0       # safety margin on top of the statement estimate
    clock_skew_s: float = 60.0    # local clock versus the issuer's
    latency_s: float = 15.0       # request and renewal latency
    max_token_life_s: float = 3600.0

    def required(self, estimate_s: float, attempts: int = 1) -> float:
        """Life the token must still have, measured as `exp - clock_skew - now` (the skew is
        applied once, on the token side). Margins are cumulative."""
        return estimate_s * max(1, attempts) + self.margin_s + self.latency_s

    @property
    def max_statement_s(self) -> float:
        """Longest estimate a freshly issued token can cover: 3600 - 60 - 300 - 15 = 3225 s."""
        return self.max_token_life_s - self.clock_skew_s - self.margin_s - self.latency_s


class RenewalFailed(RuntimeError):
    pass


class SecretUpdateFailed(RuntimeError):
    pass


class StatementTooLong(RuntimeError):
    pass


class AuthRejected(Exception):
    """HTTP 401: expired **or** invalid; indistinguishable from the response (S-01)."""


class Forbidden(Exception):
    """HTTP 403: the identity lacks permission; renewal does not help."""


class Ambiguous(Exception):
    """Connection reset, timeout or 5xx: the server may or may not have applied the request."""


def classify(status: int | None) -> type[Exception] | None:
    if status is None or status >= 500 or status in (408, 429):
        return Ambiguous
    if status == 401:
        return AuthRejected
    if status == 403:
        return Forbidden
    return None


class TokenManager:
    """One per connection. Thread-safe: concurrent callers share one renewal."""

    def __init__(self, fetch: Callable[[], Token], apply_secret: Callable[[object, Token], None],
                 policy: Policy = Policy(), clock: Callable[[], float] = time.time):
        self.fetch, self.apply_secret, self.policy, self.clock = fetch, apply_secret, policy, clock
        self.current: Token | None = None
        self.usable = True
        self.renewals = 0
        self.overruns: list[float] = []  # seconds by which statements exceeded their estimate
        self._lock = threading.Lock()

    def remaining(self) -> float:
        if self.current is None:
            return 0.0
        return self.current.expires_at - self.policy.clock_skew_s - self.clock()

    def ensure(self, conn, estimate_s: float | None, attempts: int = 1) -> None:
        """An estimate is a bound the caller commits to, not a guarantee: a statement that runs
        longer can still meet an expired token (it then fails with 401 and is handled as such).
        `None` (unpredictable duration) is refused: split the work into bounded parts."""
        if estimate_s is None:
            raise StatementTooLong("no duration bound: split into bounded, idempotent parts")
        if estimate_s * max(1, attempts) > self.policy.max_statement_s:
            raise StatementTooLong(f"estimate {estimate_s:.0f} s x {attempts} exceeds the "
                                   f"{self.policy.max_statement_s:.0f} s a fresh token covers: split the statement")
        need = self.policy.required(estimate_s, attempts)
        with self._lock:
            if not self.usable:
                raise SecretUpdateFailed("connection marked unusable after a failed secret update: reconnect")
            if self.remaining() >= need:
                return
            self._renew(conn, need)

    def force_renew(self, conn, estimate_s: float) -> None:
        with self._lock:
            self._renew(conn, self.policy.required(estimate_s))

    def _renew(self, conn, need: float) -> None:
        try:
            tok = self.fetch()
        except Exception as exc:  # noqa: BLE001
            raise RenewalFailed(f"token source failed: {type(exc).__name__}") from None
        if tok.expires_at - self.policy.clock_skew_s - self.clock() < need:
            raise RenewalFailed("fresh token too short for the statement (source returned a near-expiry token)")
        try:
            self.apply_secret(conn, tok)
        except Exception as exc:  # noqa: BLE001
            self.usable = False
            raise SecretUpdateFailed(f"secret update failed: {type(exc).__name__}; connection unusable") from None
        self.current = tok
        self.renewals += 1


def run_statement(mgr: TokenManager, conn, execute: Callable[[object], object], *, estimate_s: float | None,
                  idempotent: bool, reconcile: Callable[[object], bool] | None = None,
                  on_failure: Callable[[str], None] | None = None) -> tuple[str, object]:
    """Run one statement under the renewal rules. Returns (outcome, result or reason).

    - renewal or secret-update failure: the statement never starts (FAILED);
    - 401: renew once; retry only if `idempotent`; a second 401 is FAILED (`auth-rejected`);
    - 403: FAILED, no renewal;
    - ambiguous: `reconcile(conn)` (did it commit?) decides; without it, NEEDS_RECONCILIATION;
      if it did not commit and the statement is idempotent, retry once;
    - every failure calls `on_failure(reason)` so the caller can schedule orphan and multipart cleanup.
    """
    def fail(reason: str):
        if on_failure:
            on_failure(reason)
        return FAILED, reason

    try:
        mgr.ensure(conn, estimate_s)
    except (RenewalFailed, SecretUpdateFailed, StatementTooLong) as exc:
        return FAILED, f"not started: {exc}"
    t0 = mgr.clock()
    try:
        out = execute(conn)
        if mgr.clock() - t0 > estimate_s:
            mgr.overruns.append(round(mgr.clock() - t0 - estimate_s, 1))  # the estimate was wrong: recorded
        return OK, out
    except Forbidden:
        return fail("forbidden (403): permission, not credential age")
    except AuthRejected:
        try:
            mgr.force_renew(conn, estimate_s)
        except (RenewalFailed, SecretUpdateFailed) as exc:
            return fail(f"auth-rejected (401) and renewal failed: {exc}")
        if not idempotent:
            return fail("auth-rejected (401); statement not idempotent: not retried")
        try:
            return RETRIED, execute(conn)
        except AuthRejected:
            return fail("auth-rejected (401) again after renewal: invalid credential or permission, not expiry")
        except (Forbidden, Ambiguous) as exc:
            return fail(f"{type(exc).__name__} on retry")
    except Ambiguous:
        if reconcile is None:
            if on_failure:
                on_failure("ambiguous")
            return NEEDS_RECONCILIATION, "ambiguous outcome; no reconciliation available"
        try:
            committed = reconcile(conn)
        except Exception as exc:  # noqa: BLE001
            return NEEDS_RECONCILIATION, f"reconciliation failed: {type(exc).__name__}"
        if committed:
            return OK, "committed (confirmed by reconciliation)"
        if on_failure:
            on_failure("ambiguous, not committed")
        if not idempotent:
            return NEEDS_RECONCILIATION, "not committed; statement not idempotent: operator decision"
        try:
            mgr.ensure(conn, estimate_s)
            return RETRIED, execute(conn)
        except Exception as exc:  # noqa: BLE001
            return fail(f"retry after reconciliation failed: {type(exc).__name__}")
