"""Hybrid lease (ADR 0013, owner decision A-09): the live lease in Firestore, the protected
genesis records in Cloud Storage. Offline implementation; level: simulation until an authenticated
validation (doc 26 §6).

Why two services (G-08 evidence, doc 24 §10):
- Firestore: a holder with entities create/update/get cannot delete the lease (403 measured);
  conditional writes on `currentDocument.exists=false` / `currentDocument.updateTime`.
- Cloud Storage: a holder with objects create/get only cannot overwrite (403) or delete (403) an
  object, and a create over an existing one fails its precondition (412): measured. Firestore could
  not give that for the marker (update is database-wide: a holder overwrote it, 200).

Genesis records (create-only, in a dedicated bucket, keys below; no listing needed):
- phase 1, the **marker** `lease-genesis/<id>.json`: written before the first lease document;
- phase 2, the **commit** `lease-genesis/<id>.committed.json`: written once the lease document is
  known to exist. It is what separates "an initialization that never finished" from "a lease that
  existed and is gone".

Both carry: schema, lease id, scope (where the lease lives), campaign id, the initialization
operation id, the creating run, creation time, the lease key and a SHA-256 digest of those fields.
No credential, token or personal data.

There is no transaction across the two services. Every combination is classified by
`classify()` (state machine, doc 26 §3) and every state that cannot be told apart safely fails
closed; recovery is `admin_recover()`, run by a separate, audited identity.

Fencing: `fence()` is the pair (lease generation, Firestore `updateTime`). The generation can
repeat (write-back of an old body by an identity with update; admin recreation); `updateTime`
grows on every write of one document, and a recreated document gets a later one
[D: server-assigned commit time]. `fence_newer()` defines the order; `verify()` re-reads the
document immediately before an external call. A call already issued cannot be fenced by GCP
resource APIs (doc 23 §4): the residual window is from `verify()` to the call.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
from collections.abc import Callable

from .lease import (
    GENESIS_GRACE_S, SKEW_S, Holder, Lease, LeaseBusy, LeaseCorrupt, LeaseLost, LeaseMissing, LeaseUnavailable,
    NotFound, PreconditionFailed, Store, Unavailable, _iso, _parse, key_for, utcnow,
)

MARKER_SCHEMA = "pdr-lease-genesis/2"
PHASES = ("marker", "committed")


def marker_key(deployment_id: str) -> str:
    return f"lease-genesis/{deployment_id}.json"


def commit_key(deployment_id: str) -> str:
    return f"lease-genesis/{deployment_id}.committed.json"


def _digest(rec: dict) -> str:
    core = {k: v for k, v in rec.items() if k != "digest"}
    return hashlib.sha256(json.dumps(core, sort_keys=True).encode()).hexdigest()


def genesis_record(phase: str, deployment_id: str, scope: str, holder: Holder, now: dt.datetime,
                   campaign_id: str | None = None, init_op_id: str | None = None, **extra) -> dict:
    if phase not in PHASES:
        raise ValueError(phase)
    rec = {"schema": MARKER_SCHEMA, "phase": phase, "lease_id": deployment_id, "scope": scope,
           "lease_key": key_for(deployment_id), "campaign_id": campaign_id,
           "init_op_id": init_op_id or holder.owner_id,
           "created_by": {"kind": holder.kind, "run_id": holder.run_id}, "created_at": _iso(now), **extra}
    rec["digest"] = _digest(rec)
    return rec


class MarkerCorrupt(LeaseCorrupt):
    """A genesis record that cannot be trusted: unreadable JSON, wrong schema, bad digest, or one
    naming another lease or scope."""


def parse_genesis(body: bytes, phase: str, deployment_id: str, scope: str) -> dict:
    try:
        rec = json.loads(body)
    except (ValueError, UnicodeDecodeError) as exc:
        raise MarkerCorrupt(f"genesis {phase} is not JSON") from exc
    if not isinstance(rec, dict) or rec.get("schema") != MARKER_SCHEMA or rec.get("phase") != phase:
        raise MarkerCorrupt(f"genesis {phase} has another schema or phase")
    if rec.get("digest") != _digest(rec):
        raise MarkerCorrupt(f"genesis {phase} digest mismatch")
    if rec.get("lease_id") != deployment_id or rec.get("lease_key") != key_for(deployment_id):
        raise MarkerCorrupt(f"genesis {phase} names another lease")
    if rec.get("scope") != scope:
        raise MarkerCorrupt(f"genesis {phase} names another scope ({rec.get('scope')!r})")
    return rec


# --- state machine ------------------------------------------------------------------------------
# Inputs: lease document (present / absent), marker (absent / valid), commit (absent / valid), who
# asks, the time. A read that fails or a corrupt record never reaches classify(): UNKNOWN or
# CORRUPT are raised by the readers.
FRESH = "fresh"                    # nothing: write marker, lease, commit
RESUME = "resume"                  # own unfinished initialization: write lease (and commit)
IN_PROGRESS = "in-progress"        # someone else's initialization, within the grace: busy
INCOMPLETE = "incomplete"          # someone else's unfinished initialization, past the grace
LOST = "lost"                      # committed, lease gone: never recreated by a holder
READY = "ready"                    # lease and marker: normal protocol (commit written if missing)
LEASE_WITHOUT_MARKER = "lease-without-marker"

ACTIONS = {
    FRESH: "create marker → create lease → create commit",
    RESUME: "create lease (adopt if it landed) → create commit",
    IN_PROGRESS: "LeaseBusy: retry later",
    INCOMPLETE: "LeaseMissing (admin_recover), unless the asker is a restart of the initializing run past "
                "that run's platform bound: then RESUME",
    LOST: "LeaseMissing: admin_recover only (break-glass, doc 11)",
    READY: "normal protocol; write the commit if it is missing",
    LEASE_WITHOUT_MARKER: "LeaseCorrupt for every acquisition; the current holder keeps renewing; admin_recover",
}


def classify(lease_present: bool, marker: dict | None, commit: dict | None, holder: Holder,
             now: dt.datetime, grace_s: int, initializer_bound_s: int | None = None) -> str:
    if lease_present:
        return READY if marker is not None else LEASE_WITHOUT_MARKER
    if marker is None:
        # A commit without a marker cannot be written by this code: treat as lost, not fresh.
        return LOST if commit is not None else FRESH
    if commit is not None:
        return LOST
    if marker.get("init_op_id") == holder.owner_id:
        return RESUME
    created = _parse(marker.get("created_at"))
    if created is None:
        return INCOMPLETE
    if now < created + dt.timedelta(seconds=grace_s + SKEW_S):
        return IN_PROGRESS
    by = marker.get("created_by") or {}
    same_run = by.get("run_id") == holder.run_id and by.get("kind") == holder.kind
    bound = initializer_bound_s if initializer_bound_s is not None else holder.max_runtime_s
    if same_run and now >= created + dt.timedelta(seconds=bound + SKEW_S):
        # The same execution restarted (new process, new owner id) after the first process's
        # platform bound: that process cannot still be writing. No commit exists, so the lease
        # was never confirmed; residual (doc 26 §3.3): a lease created whose commit write failed
        # and that an admin then deleted looks the same.
        return RESUME
    return INCOMPLETE


class HybridLease(Lease):
    """`Lease` over a Firestore lease store and a create-only GCS genesis store. The protocol
    (acquire, renew, intent, release, adopt, takeover rules) is the base class's, unchanged."""

    def __init__(self, lease_store: Store, genesis_store: Store, deployment_id: str, holder: Holder, ttl_s: int,
                 safety_s: int, *, scope: str, campaign_id: str | None = None,
                 clock: Callable[[], dt.datetime] = utcnow, monotonic=None, genesis_grace_s: int = GENESIS_GRACE_S):
        kw = {} if monotonic is None else {"monotonic": monotonic}
        super().__init__(lease_store, deployment_id, holder, ttl_s, safety_s, clock, genesis_grace_s=genesis_grace_s,
                         **kw)
        self.genesis_store, self.scope, self.campaign_id = genesis_store, scope, campaign_id
        self.state: str | None = None  # last classified state, for the caller's evidence

    # --- genesis records ----------------------------------------------------------------------
    def _read_genesis(self, phase: str) -> dict | None:
        key = marker_key(self.deployment_id) if phase == "marker" else commit_key(self.deployment_id)
        try:
            got = self.genesis_store.get(key)
        except Unavailable as exc:
            raise LeaseUnavailable(f"genesis {phase} unreadable ({exc}): nothing decided, retry later") from exc
        return None if got is None else parse_genesis(got[0], phase, self.deployment_id, self.scope)

    def _create_genesis(self, phase: str, now: dt.datetime, init_op_id: str | None = None) -> dict:
        """Create-only write. A 412 or an unknown outcome is settled by reading back, never assumed."""
        key = marker_key(self.deployment_id) if phase == "marker" else commit_key(self.deployment_id)
        rec = genesis_record(phase, self.deployment_id, self.scope, self.holder, now, self.campaign_id, init_op_id)
        try:
            self.genesis_store.put(key, json.dumps(rec, sort_keys=True).encode(), if_generation_match="0")
            return rec
        except (PreconditionFailed, Unavailable):
            pass
        got = self._read_genesis(phase)
        if got is None:
            raise LeaseUnavailable(f"genesis {phase} write outcome unknown and not stored: retry later")
        return got

    def _lease_present(self) -> bool:
        return self._read() is not None  # LeaseUnavailable / LeaseCorrupt propagate

    # --- acquisition ----------------------------------------------------------------------------
    def acquire(self, holder_inactive=None, attempts: int = 5) -> dict:
        with self._lock:
            now = self.clock()
            present = self._lease_present()
            marker = self._read_genesis("marker")
            commit = self._read_genesis("committed") if marker is not None or not present else None
            if marker is not None and commit is not None and commit.get("init_op_id") != marker.get("init_op_id"):
                raise MarkerCorrupt("genesis commit and marker name different initializations")
            self.state = classify(present, marker, commit, self.holder, now, self.genesis_grace_s)
            if self.state == LEASE_WITHOUT_MARKER:
                raise LeaseCorrupt("lease exists without its genesis marker: acquisition refused; admin_recover")
            if self.state == IN_PROGRESS:
                raise LeaseBusy("first acquisition in progress by another initializer")
            if self.state in (INCOMPLETE, LOST):
                raise LeaseMissing(f"genesis state {self.state}: recreation refused; admin_recover (doc 26 §3)")
            if self.state == FRESH:
                marker = self._create_genesis("marker", now)
                if marker.get("init_op_id") != self.holder.owner_id:
                    raise LeaseBusy("another initializer created the marker first")
            init_op = marker["init_op_id"]
            rec = super().acquire(holder_inactive, attempts)
            if commit is None:
                self._create_genesis("committed", self.clock(), init_op_id=init_op)
            return rec

    def _genesis(self, now: dt.datetime) -> None:
        """Called by the base class just before it creates a lease document from nothing. The
        marker was settled by acquire(); re-check that it is still this initialization's."""
        marker = self._read_genesis("marker")
        if marker is None:
            raise LeaseMissing("genesis marker vanished during initialization: refused")
        if self.state == READY:
            raise LeaseMissing("lease vanished between the state read and the write: refused")

    # --- fencing --------------------------------------------------------------------------------
    def verify(self, min_remaining_s: float = 0.0) -> tuple[int, str]:
        """Re-read the lease immediately before an external call: still ours, unchanged since our
        last write, with enough validity left. Returns the fence pair."""
        with self._lock:
            self.ensure(min_remaining_s)
            cur = self._read()
            if cur is None:
                self._lost = True
                raise LeaseLost("lease document gone")
            rec, token = cur
            if token != self._etag or (rec.get("holder") or {}).get("owner_id") != self.holder.owner_id:
                self._lost = True
                raise LeaseLost("lease written by someone else since this holder's last write")
            return rec["generation"], token


def fence_newer(new: tuple[int, str], seen: tuple[int, str] | None) -> bool:
    """Order of fence pairs for consumers that keep the highest pair seen per deployment: a higher
    generation wins; at the same generation a later `updateTime` wins (write-back of an old body).
    A lower generation is refused even with a later `updateTime` (admin recreation must restart
    numbering above every pair consumers saw: `admin_recover(min_generation=...)`). Holds for one
    Firestore document with server-assigned commit times; not a property of other services."""
    if seen is None:
        return True
    return new[0] > seen[0] or (new[0] == seen[0] and _ts(new[1]) > _ts(seen[1]))


def _ts(token: str) -> tuple:
    # RFC 3339 with up to nanoseconds; compare numerically, not as strings of varying length
    date, _, frac = token.rstrip("Z").partition(".")
    return date, int((frac or "0").ljust(9, "0")[:9])


def admin_recover(lease_store: Store, genesis_store: Store, deployment_id: str, *, scope: str, operator: Holder,
                  min_generation: int, audit_ref: str, reason: str, campaign_id: str | None = None,
                  clock: Callable[[], dt.datetime] = utcnow) -> dict:
    """Break-glass (doc 11, doc 26 §3.4), run by the recovery identity only (create on the lease
    collection and create on the genesis bucket; a separate service account, never a holder,
    with its own audit trail). Writes a **released** lease document numbered at `min_generation`
    (which must exceed every fence pair consumers recorded, taken from their records and the audit
    logs), then the missing genesis records. Never overwrites an existing lease document."""
    if not audit_ref.strip() or not reason.strip():
        raise ValueError("recovery needs an audit reference and a reason")
    if min_generation < 1:
        raise ValueError("min_generation must be positive")
    now = clock()
    lease = HybridLease(lease_store, genesis_store, deployment_id, operator, 600, 60, scope=scope,
                        campaign_id=campaign_id, clock=clock)
    if lease._lease_present():
        raise LeaseBusy("a lease document exists: nothing to recover")
    rec = {"schema": 1, "deployment_id": deployment_id, "status": "released", "generation": min_generation,
           "holder": operator.as_dict(), "acquired_at": _iso(now), "renewed_at": _iso(now), "expires_at": _iso(now),
           "released_at": _iso(now), "outcome": "recovered", "intent": None,
           "recovery": {"audit_ref": audit_ref[:200], "reason": reason[:200], "at": _iso(now)},
           "history": [{"at": _iso(now), "event": "recovered by admin", "kind": operator.kind,
                        "run_id": operator.run_id, "generation": min_generation}]}
    try:
        lease_store.put(key_for(deployment_id), json.dumps(rec, sort_keys=True).encode(), if_generation_match="0")
    except (PreconditionFailed, NotFound) as exc:
        raise LeaseBusy("a lease document appeared during recovery") from exc
    marker = lease._read_genesis("marker")
    if marker is None:
        marker = lease._create_genesis("marker", now)
    if lease._read_genesis("committed") is None:
        lease._create_genesis("committed", now, init_op_id=marker["init_op_id"])
    return rec
