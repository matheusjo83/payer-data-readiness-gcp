"""Classify a database connection or statement attempt (A-17 §3: C12 and C13).

S-02 lost C12 and C13 to one defect: every failure was read as the expected outcome. C12 counted a
query that ran before the new proxy listened as a denial, and C13 counted every database error
as "unreachable". Here each attempt is reduced to facts (listener state, timeout, exception
class, SQLSTATE, whether the proxy log shows an authorization refusal since a mark) and mapped to
one class. Only `connector_authorization_denied` counts as a revocation, and only
`sql_permission_denied` counts as a SQL-level denial. The infrastructure classes never count as
either.

SQLSTATEs [D: PostgreSQL 16 Appendix A]: 28000 invalid_authorization_specification, 28P01
invalid_password, 42501 insufficient_privilege, 42704 undefined_object, 55006 object_in_use,
57P01 admin_shutdown, 57P03 cannot_connect_now, class 08 connection exceptions.
"""

from __future__ import annotations

from dataclasses import dataclass

OK = "ok"
PROXY_NOT_LISTENING = "proxy_not_listening"
TIMEOUT = "timeout"
NETWORK_UNREACHABLE = "network_unreachable"
INSTANCE_UNAVAILABLE = "instance_unavailable"
CONNECTOR_AUTHZ_DENIED = "connector_authorization_denied"
AUTHENTICATION_FAILED = "authentication_failed"
SQL_PERMISSION_DENIED = "sql_permission_denied"
OBJECT_MISSING = "object_missing"
OBJECT_IN_USE = "object_in_use"
OTHER = "other_error"

INFRASTRUCTURE = frozenset({PROXY_NOT_LISTENING, TIMEOUT, NETWORK_UNREACHABLE, INSTANCE_UNAVAILABLE})
CLASSES = frozenset({OK, OTHER, CONNECTOR_AUTHZ_DENIED, AUTHENTICATION_FAILED, SQL_PERMISSION_DENIED,
                     OBJECT_MISSING, OBJECT_IN_USE} | INFRASTRUCTURE)

# Cloud SQL Auth Proxy log markers of an authorization refusal (kept in step with tools/s02/cases.py)
AUTHZ_MARKERS = ("NOT_AUTHORIZED", "403", "PERMISSION_DENIED", "cloudsql.instances.connect", "not authorized")
UNAVAILABLE_MARKERS = ("instance is not running", "SQL_INSTANCE_NOT_RUNNING", "STOPPED", "is not in RUNNABLE state",
                       "the database system is starting up", "the database system is shutting down")
# libpq reports connection-time authentication failures without a SQLSTATE (found in the A-17 local drill)
AUTH_MARKERS = ("password authentication failed", "authentication failed", "no pg_hba.conf entry", "PAM authentication failed")
NETWORK_MARKERS = ("Connection refused", "could not connect", "No route to host", "Network is unreachable",
                   "server closed the connection unexpectedly", "connection reset", "EOF detected")


@dataclass(frozen=True)
class Attempt:
    """Facts about one attempt. `message` must already be redacted by the caller."""
    ok: bool
    listener_up: bool | None = None
    timed_out: bool = False
    exception: str | None = None       # class name, e.g. "OperationalError"
    sqlstate: str | None = None
    message: str = ""
    proxy_authz_marker: bool = False   # proxy log since the mark shows an authorization refusal
    proxy_unavailable_marker: bool = False


def classify(a: Attempt) -> str:
    if a.ok:
        return OK
    if a.listener_up is False:
        return PROXY_NOT_LISTENING
    if a.proxy_authz_marker:
        return CONNECTOR_AUTHZ_DENIED
    st = a.sqlstate or ""
    if st in ("57P01", "57P03") or a.proxy_unavailable_marker or any(m in a.message for m in UNAVAILABLE_MARKERS):
        return INSTANCE_UNAVAILABLE
    if st in ("28000", "28P01") or (not st and any(m in a.message for m in AUTH_MARKERS)):
        return AUTHENTICATION_FAILED
    if st == "42501":
        return SQL_PERMISSION_DENIED
    if st == "42704":
        return OBJECT_MISSING
    if st == "55006":
        return OBJECT_IN_USE
    if a.timed_out:
        return TIMEOUT
    if st.startswith("08") or (not st and any(m in a.message for m in NETWORK_MARKERS)):
        return NETWORK_UNREACHABLE
    return OTHER


def log_has_marker(text: str, markers: tuple[str, ...] = AUTHZ_MARKERS) -> bool:
    return any(m in text for m in markers)


def is_infrastructure(cls: str) -> bool:
    return cls in INFRASTRUCTURE
