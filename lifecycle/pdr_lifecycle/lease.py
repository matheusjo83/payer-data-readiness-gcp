"""Deployment lease in the control project's state bucket (ADR 0005, 0008; doc 10 §3; backlog 0.2-08):
mutual exclusion of campaign, cleanup and watchdog over one deployment.

Provenance: adapted from payer-data-readiness-aws `lifecycle/pdr_lifecycle/lease.py` @
11c345adf06981a7af3a1e9c9f207067efbde64c (main, merged from PR #11). MIT License, Copyright (c)
2026 Matheus Julio de Oliveira. Changes: the S3 conditional writes (`If-None-Match: *`, `If-Match:
<ETag>`) are replaced by GCS generation preconditions (`ifGenerationMatch=0` to create,
`ifGenerationMatch=<generation>` for every later write); `S3Store` is replaced by `GCSStore` over
the JSON API with an injected transport and token provider; the delete paragraph is rewritten
for GCS (below). The protocol, its guarantees and its limits are unchanged.

One object per deployment, `leases/<deployment id>.json`, written only with generation
preconditions [D: request preconditions; 412 when the precondition fails]. Release is a
conditional overwrite with `status = released`, never a delete. **GCP difference:** replacing an
object requires `storage.objects.delete` as well as `storage.objects.create` [D: Cloud Storage IAM
permissions, read 2026-12-11], so every lease holder can technically delete the object; the AWS
guarantee "no role may delete it" does not port. Mitigation: the state bucket is versioned with
soft delete, and acquisition reads the newest noncurrent version whenever the object is absent:
a deleted lease is judged exactly like a live one (a live holder still blocks), the counter
continues from it, and its pending intent is handed over as `previous_intent`. If that history
cannot be read, acquisition fails closed (`LeaseMissing`). The previous holder detects the
replacement at its next conditional write. Deletion therefore no longer bypasses the takeover
rules; what remains is a window between a holder's last intent and its call, and an identity
with lease write access can still overwrite the record (doc 23).

Guarantees and their limits:

- **Atomic acquisition.** Two acquirers that read the same state race on the same conditional
  write; GCS accepts one (HTTP 200) and refuses the other (412).
- **Ownership.** Every write after acquisition is conditional on the generation this holder last wrote.
  A holder that lost the lease (taken over, or overwritten after an ambiguous write) gets 412 on its
  next write and stops: a stale process can never overwrite a newer holder's lease.
- **Expiry is never authorization.** A held lease past its expiry is taken over only with a proof
  that the holder is no longer running: either an external check (a GitHub run in a terminal
  state) or the holder's own platform bound (`max_runtime_s`: a job's timeout, a Cloud Run task timeout)
  elapsed since its last heartbeat. Expiry and either proof together, never expiry alone. And
  holding the lease is necessary for a destructive step, never sufficient: the cleanup's ownership
  cross-check still applies.
- **Fencing.** `generation` grows on every acquisition and takeover; it is the fencing token.
  GCP resource APIs (Cloud SQL, Cloud Run, Compute Engine) accept no fencing token [H], so the token fences
  only the writes this project controls (the lease, the registry). For service calls the
  protection is a conditional *intent* write immediately before each destructive call
  (`intent()`): it succeeds only while this holder still owns the lease and leaves at least
  `safety_s` of validity, which bounds the window in which a paused process could still issue a
  call after losing the lease. The window is not zero (a process paused between the intent write
  and the call); see doc 10 §3.
- **Unavailable GCS.** A write whose outcome is unknown (timeout, 5xx, connection loss) is
  `LeaseUnavailable`: the caller starts no new destructive step until a renewal succeeds, and the
  lease counts as lost once the local deadline passes. The local deadline is measured on the
  monotonic clock from the moment the last successful write was *sent*, so it never outlasts the
  expiry the other actors see (they also allow `SKEW_S` of clock skew).
"""

from __future__ import annotations

import datetime as dt
import json
import threading
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import quote, urlencode

KINDS = ("campaign", "cleanup", "watchdog")
SCHEMA = 1
SKEW_S = 60  # clock skew allowed between actors when judging another holder's expiry
HISTORY = 20  # transitions kept in the object
GENESIS_GRACE_S = 300  # a foreign marker younger than this is a first acquisition in progress


def key_for(deployment_id: str) -> str:
    return f"leases/{deployment_id}.json"


def genesis_key_for(deployment_id: str) -> str:
    """Existence marker, written once before the first lease (doc 23 §9). Lease writers may create
    and read it but never delete it (custom role pdrLeaseGenesisCreator, prefix `lease-genesis/`;
    creating an absent object needs no delete permission [D])."""
    return f"lease-genesis/{deployment_id}.json"


class LeaseError(RuntimeError):
    pass


class LeaseBusy(LeaseError):
    """Held by someone else, not provably inactive."""


class LeaseLost(LeaseError):
    """This holder no longer owns the lease: stop every destructive step."""


class LeaseMissing(LeaseError):
    """The lease object is absent but its history cannot be read: fail closed (T-18)."""


class LeaseUnavailable(LeaseError):
    """GCS could not be reached or the outcome of a write is unknown: start nothing new."""


class LeaseCorrupt(LeaseError):
    """The object is unreadable or names another deployment: never overwritten automatically."""


class PreconditionFailed(Exception):
    pass


class _GenesisInProgress(PreconditionFailed):
    """Another acquirer created the marker moments ago and may not have written the lease yet:
    read again (and end as LeaseBusy), never as a lost history."""


class NotFound(Exception):
    pass


class Unavailable(Exception):
    pass


class Store(Protocol):
    """`get` returns (body, generation) or None; `put` writes only if the object's current
    generation equals `if_generation_match` ("0": the object must not exist) and returns the new
    generation. Generations are strings (GCS returns int64 values as strings in JSON)."""

    def get(self, key: str) -> tuple[bytes, str] | None: ...
    def put(self, key: str, body: bytes, *, if_generation_match: str) -> str: ...
    def previous(self, key: str) -> bytes | None:
        """Body of the most recent noncurrent version (deleted or overwritten), or None if the key
        never had one. Raises Unavailable when the history cannot be read."""
        ...


Transport = Callable[[str, str, dict, bytes | None], tuple[int, dict, bytes]]


class GCSStore:
    """The state bucket through the Cloud Storage JSON API. `transport(method, url, headers, body)`
    returns (status, headers, body); `token()` returns a short-lived OAuth access token (from the
    metadata server or the workflow's WIF credentials, never a key file). Both are injected so
    the request shapes are tested offline; nothing here opens a network connection by itself."""

    API = "https://storage.googleapis.com/storage/v1"
    UPLOAD = "https://storage.googleapis.com/upload/storage/v1"

    def __init__(self, bucket: str, transport: Transport, token: Callable[[], str]):
        self.bucket, self.transport, self.token = bucket, transport, token

    @staticmethod
    def _classify(status: int, detail: str = "") -> Exception:
        if status == 412:
            return PreconditionFailed(412)
        if status == 404:
            return NotFound(404)
        return Unavailable(f"HTTP {status} {detail}"[:300])

    def _call(self, method: str, url: str, body: bytes | None = None, content_type: str | None = None):
        headers = {"Authorization": f"Bearer {self.token()}"}
        if content_type:
            headers["Content-Type"] = content_type
        try:
            return self.transport(method, url, headers, body)
        except (OSError, TimeoutError) as exc:
            raise Unavailable(f"{type(exc).__name__}: {exc}"[:300]) from exc

    def get(self, key: str):
        status, headers, body = self._call("GET", f"{self.API}/b/{quote(self.bucket, safe='')}/o/{quote(key, safe='')}?alt=media")
        if status == 200:
            gen = {k.lower(): v for k, v in headers.items()}.get("x-goog-generation")
            if not gen:
                raise Unavailable("response without x-goog-generation")
            return body, str(gen)
        if status == 404:
            return None
        raise self._classify(status)

    def previous(self, key: str) -> bytes | None:
        """Newest earlier version of the key: noncurrent (versions listing) **or soft-deleted**.

        A holder has storage.objects.delete (T-18), so it can also delete noncurrent generations;
        those land in soft delete (retention 7 days, bucket policy that holders cannot change),
        so both listings are read and the highest generation wins (doc 23 §6). Either listing
        failing raises Unavailable: no evidence, no creation (fail closed). Needs
        storage.objects.list and get on the prefix [H: soft-deleted listing and get permissions
        and parameters to confirm at G-08]."""
        b = quote(self.bucket, safe="")
        found: list[tuple[int, str]] = []
        for flag, marker in (("versions", "timeDeleted"), ("softDeleted", "softDeleteTime")):
            query = urlencode({"prefix": key, flag: "true", "fields": f"items(name,generation,{marker})"})
            status, _h, body = self._call("GET", f"{self.API}/b/{b}/o?{query}")
            if status != 200:
                raise Unavailable(f"{flag} listing HTTP {status}")
            try:
                items = json.loads(body or b"{}").get("items", [])
                found += [(int(i["generation"]), flag) for i in items if i.get("name") == key and i.get(marker)]
            except (ValueError, KeyError, TypeError) as exc:
                raise Unavailable(f"{flag} listing is not usable") from exc
        if not found:
            return None
        gen, flag = max(found)
        extra = "&softDeleted=true" if flag == "softDeleted" else ""
        status, _h, data = self._call("GET", f"{self.API}/b/{b}/o/{quote(key, safe='')}?alt=media&generation={gen}{extra}")
        if status != 200:
            raise Unavailable(f"earlier version read HTTP {status}")
        return data

    def put(self, key: str, body: bytes, *, if_generation_match: str) -> str:
        if if_generation_match is None or not str(if_generation_match).isdigit():
            raise ValueError("lease writes are always conditional on a generation")
        query = urlencode({"uploadType": "media", "name": key, "ifGenerationMatch": str(if_generation_match)})
        status, _headers, resp = self._call("POST", f"{self.UPLOAD}/b/{quote(self.bucket, safe='')}/o?{query}",
                                            body, "application/json")
        if status == 200:
            try:
                return str(json.loads(resp)["generation"])
            except (ValueError, KeyError) as exc:
                raise Unavailable("upload response without a generation") from exc
        raise self._classify(status)


@dataclass(frozen=True)
class Holder:
    kind: str  # campaign | cleanup | watchdog
    run_id: str  # GitHub run ID, Cloud Run job execution name
    max_runtime_s: int  # platform-enforced bound on the holder process (job timeout, task timeout)
    owner_id: str = ""  # unique per acquisition attempt; generated when empty

    def __post_init__(self):
        if self.kind not in KINDS:
            raise ValueError(f"unknown holder kind {self.kind!r}")
        if self.max_runtime_s <= 0:
            raise ValueError("max_runtime_s must be positive")
        if not self.owner_id:
            object.__setattr__(self, "owner_id", uuid.uuid4().hex)

    def as_dict(self) -> dict:
        return {"kind": self.kind, "owner_id": self.owner_id, "run_id": self.run_id, "max_runtime_s": self.max_runtime_s}


def _iso(t: dt.datetime) -> str:
    return t.astimezone(dt.UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _parse(t: str | None) -> dt.datetime | None:
    if not t:
        return None
    v = dt.datetime.fromisoformat(t)
    return v if v.tzinfo else None


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.UTC)


def proven_inactive_by_runtime(record: dict, now: dt.datetime) -> bool:
    """The holder's own platform bound has passed since its last heartbeat (plus skew)."""

    h = record.get("holder") or {}
    last = _parse(record.get("renewed_at")) or _parse(record.get("acquired_at"))
    bound = h.get("max_runtime_s")
    if last is None or not isinstance(bound, int) or bound <= 0:
        return False
    return now >= last + dt.timedelta(seconds=bound + SKEW_S)


def expired(record: dict, now: dt.datetime) -> bool:
    exp = _parse(record.get("expires_at"))
    return exp is None or now >= exp + dt.timedelta(seconds=SKEW_S)


class Lease:
    """One holder's handle on one deployment's lease. Thread-safe (a heartbeat thread and the
    main thread share it)."""

    def __init__(self, store: Store, deployment_id: str, holder: Holder, ttl_s: int, safety_s: int,
                 clock: Callable[[], dt.datetime] = utcnow, monotonic: Callable[[], float] = time.monotonic,
                 genesis_grace_s: int = GENESIS_GRACE_S):
        if not 0 < safety_s < ttl_s:
            raise ValueError("0 < safety_s < ttl_s")
        self.genesis_grace_s = genesis_grace_s
        self.store, self.deployment_id, self.holder = store, deployment_id, holder
        self.key, self.ttl_s, self.safety_s = key_for(deployment_id), ttl_s, safety_s
        self.clock, self.monotonic = clock, monotonic
        self._lock = threading.RLock()
        self._etag: str | None = None  # the GCS generation this holder last wrote
        self._record: dict | None = None
        self._deadline = 0.0  # monotonic
        self._lost = False
        self._seq = 0
        self._ambiguous: dict | None = None

    # --- state --------------------------------------------------------------------------------
    @property
    def generation(self) -> int | None:
        return (self._record or {}).get("generation")

    @property
    def held(self) -> bool:
        with self._lock:
            return self._etag is not None and not self._lost and self.monotonic() < self._deadline

    def remaining(self) -> float:
        with self._lock:
            return 0.0 if self._etag is None or self._lost else max(0.0, self._deadline - self.monotonic())

    def ownership(self) -> dict:
        """What a later job of the same holder needs to release it (no secret)."""
        return {"deployment_id": self.deployment_id, "owner_id": self.holder.owner_id, "generation": self.generation}

    def fence(self) -> tuple[int | None, str | None]:
        """Fencing token for writes this project controls: (lease generation, store token).
        The store token is the object generation (GCS) or `updateTime` (Firestore), both strictly
        increasing per key [D]. The lease generation alone can repeat on Firestore after a
        write-back of an old body (doc 23 §8); the pair cannot. A consumer keeps the highest pair it
        has seen per deployment and refuses lower ones. External GCP APIs cannot check it."""
        return self.generation, self._etag

    # --- helpers ------------------------------------------------------------------------------
    def _read(self) -> tuple[dict, str] | None:
        try:
            got = self.store.get(self.key)
        except Unavailable as exc:
            raise LeaseUnavailable(f"lease read failed: {exc}") from exc
        if got is None:
            return None
        body, etag = got
        try:
            rec = json.loads(body)
        except (ValueError, UnicodeDecodeError) as exc:
            raise LeaseCorrupt("lease object is not JSON") from exc
        if not isinstance(rec, dict) or rec.get("schema") != SCHEMA or rec.get("deployment_id") != self.deployment_id:
            raise LeaseCorrupt("lease object has another schema or names another deployment")
        return rec, etag

    def _record_for(self, base: dict | None, generation: int, event: str, now: dt.datetime, **extra) -> dict:
        history = list((base or {}).get("history", []))[-(HISTORY - 1):]
        history.append({"at": _iso(now), "event": event, "kind": self.holder.kind, "run_id": self.holder.run_id,
                        "generation": generation})
        return {"schema": SCHEMA, "deployment_id": self.deployment_id, "status": "held", "generation": generation,
                "holder": self.holder.as_dict(), "acquired_at": _iso(now), "renewed_at": _iso(now),
                "expires_at": _iso(now + dt.timedelta(seconds=self.ttl_s)), "intent": None, "history": history,
                **extra}

    def _write(self, rec: dict, *, create: bool = False, if_match: str | None = None) -> str:
        body = json.dumps(rec, sort_keys=True).encode()
        sent = self.monotonic()
        try:
            etag = self.store.put(self.key, body, if_generation_match="0" if create else if_match)
        except Unavailable as exc:
            self._ambiguous = rec  # may have landed: only this exact content may be adopted later
            raise LeaseUnavailable(f"lease write outcome unknown: {exc}") from exc
        self._ambiguous = None
        self._etag, self._record = etag, rec
        self._deadline = sent + self.ttl_s - self.safety_s
        self._lost = False
        return etag

    # --- protocol -----------------------------------------------------------------------------
    def acquire(self, holder_inactive: Callable[[dict], bool | None] | None = None, attempts: int = 5) -> dict:
        """Take the lease or raise. `holder_inactive(record)` may prove an expired holder gone
        (True), say it is still active (False) or not know (None)."""
        with self._lock:
            for _ in range(attempts):
                now = self.clock()
                cur = self._read()
                try:
                    if cur is None:
                        prev = self._previous()
                        if prev is None:
                            # No lease and no history: a first acquisition only if this deployment
                            # never had a lease. An absent history is not evidence of that; the
                            # protected genesis marker is (doc 23 §9).
                            self._genesis(now)
                            self._write(self._record_for(None, 1, "acquired", now), create=True)
                            return dict(self._record)
                        # The lease was deleted (T-18). Deletion is never a release: the deleted
                        # record is judged exactly like a live one, numbering continues, and its
                        # pending intent is handed to the next holder.
                        self._judge(prev, now, holder_inactive, deleted=True)
                        gen = int(prev.get("generation", 0)) + 1
                        rec = self._record_for(prev, gen, "acquired after deletion", now,
                                               previous_intent=prev.get("intent"))
                        self._write(rec, create=True)
                        return dict(self._record)
                    rec, etag = cur
                    h = rec.get("holder") or {}
                    if rec.get("status") == "held" and h.get("owner_id") == self.holder.owner_id:
                        # our own write whose response was lost: adopt it
                        self._etag, self._record = etag, rec
                        self._deadline = self.monotonic() + max(
                            0.0, ((_parse(rec.get("expires_at")) or now) - now).total_seconds() - self.safety_s)
                        return dict(rec)
                    gen = max(int(rec.get("generation", 0)), self._previous_generation()) + 1
                    if rec.get("status") == "released":
                        self._write(self._record_for(rec, gen, "acquired after release", now), if_match=etag)
                        return dict(self._record)
                    reason = self._judge(rec, now, holder_inactive)
                    self._write(self._record_for(rec, gen, f"takeover from {h.get('kind')} ({reason})", now,
                                                 previous_intent=rec.get("intent")), if_match=etag)
                    return dict(self._record)
                except (PreconditionFailed, NotFound):
                    continue  # another writer won the race: read again and decide again
            raise LeaseBusy("lost every acquisition race")

    def _genesis(self, now: dt.datetime) -> None:
        """Create the marker, or accept it only if this very holder created it (a crash between
        marker and lease). A marker of anyone else with no lease and no history means the lease and
        its history were lost: refuse (fail closed); recovery is the break-glass procedure."""
        gkey = genesis_key_for(self.deployment_id)
        body = json.dumps({"deployment_id": self.deployment_id, "owner_id": self.holder.owner_id,
                           "created_at": _iso(now)}, sort_keys=True).encode()
        try:
            self.store.put(gkey, body, if_generation_match="0")
            return
        except PreconditionFailed:
            pass
        except Unavailable:
            pass  # may have landed: decided below from what is stored, never assumed
        try:
            got = self.store.get(gkey)
        except Unavailable as exc:
            raise LeaseMissing(f"genesis marker unreadable ({exc}): refusing to create the lease") from exc
        if got is None:
            raise LeaseUnavailable("genesis marker write outcome unknown and not stored: retry later")
        mark = None
        if got is not None:
            try:
                mark = json.loads(got[0])
            except (ValueError, UnicodeDecodeError):
                mark = None
        if isinstance(mark, dict) and mark.get("owner_id") == self.holder.owner_id:
            return
        created = _parse(mark.get("created_at")) if isinstance(mark, dict) else None
        if created is not None and now < created + dt.timedelta(seconds=self.genesis_grace_s + SKEW_S):
            # Concurrent first acquisition (G-08 §3.1): the winner wrote the marker and is writing
            # the lease. Read again; if the lease never appears this ends as LeaseBusy, and after
            # the grace period an orphan marker of another owner is a lost lease (below).
            raise _GenesisInProgress("first acquisition in progress by another owner")
        raise LeaseMissing("lease and its history are gone but the deployment had a lease (genesis marker): "
                           "recreation refused; break-glass procedure (doc 11)")

    def _previous(self) -> dict | None:
        try:
            body = self.store.previous(self.key)
        except Unavailable as exc:
            raise LeaseMissing(f"lease absent and its history unreadable ({exc}): refusing to create it") from exc
        if body is None:
            return None
        try:
            rec = json.loads(body)
        except (ValueError, UnicodeDecodeError) as exc:
            raise LeaseMissing("lease absent and its last version is not JSON: refusing to create it") from exc
        if not isinstance(rec, dict) or rec.get("deployment_id") != self.deployment_id:
            raise LeaseMissing("lease absent and its last version names another deployment")
        return rec

    def _previous_generation(self) -> int:
        """Highest counter in the newest noncurrent version: after a restore of an old version
        (T-18 scenario 6) numbering still moves forward. Unreadable history counts as 0 here
        because the current record exists and is judged on its own."""
        try:
            body = self.store.previous(self.key)
            return int(json.loads(body).get("generation", 0)) if body else 0
        except (Unavailable, ValueError, TypeError, AttributeError):
            return 0

    def _judge(self, rec: dict, now: dt.datetime, holder_inactive, deleted: bool = False) -> str:
        """Raise LeaseBusy unless `rec` may be taken over; return the reason when it may."""
        h = rec.get("holder") or {}
        where = "deleted lease " if deleted else ""
        if rec.get("status") == "released":
            return "released"
        if not expired(rec, now):
            raise LeaseBusy(f"{where}held by {h.get('kind')} run {h.get('run_id')} until {rec.get('expires_at')}")
        external = holder_inactive(rec) if holder_inactive else None
        if external is False:
            raise LeaseBusy(f"{where}expired, but {h.get('kind')} run {h.get('run_id')} is still active")
        if external is not True and not proven_inactive_by_runtime(rec, now):
            raise LeaseBusy(f"{where}expired, but {h.get('kind')} run {h.get('run_id')} is not proven inactive "
                            "(expiry alone never authorizes a takeover)")
        return "external check" if external is True else "runtime bound elapsed"

    def _update(self, event: str, *, intent: str | None = None, release: bool = False, outcome: str | None = None,
                extend: bool = True) -> dict:
        with self._lock:
            if self._etag is None or self._lost:
                raise LeaseLost("not held")
            now = self.clock()
            rec = dict(self._record)
            rec["history"] = (list(rec.get("history", [])) + [
                {"at": _iso(now), "event": event, "kind": self.holder.kind, "run_id": self.holder.run_id,
                 "generation": rec["generation"]}])[-HISTORY:]
            if extend:
                rec["renewed_at"] = _iso(now)
                rec["expires_at"] = _iso(now + dt.timedelta(seconds=self.ttl_s))
            if intent is not None:
                self._seq += 1
                rec["intent"] = {"seq": self._seq, "operation": intent[:200], "at": _iso(now)}
            if release:
                rec.update(status="released", released_at=_iso(now), outcome=outcome, intent=None)
            try:
                try:
                    self._write(rec, if_match=self._etag)
                except PreconditionFailed:
                    # Our previous write may have landed with its response lost (an ambiguous
                    # outcome): adopt it once if the object still names this owner and generation.
                    # Only the exact content of that ambiguous write qualifies: a restored old
                    # version also names this owner and generation, and must not be adopted (T-18).
                    cur = self._read()
                    mine = cur is not None and self._ambiguous is not None and cur[0] == self._ambiguous
                    if not mine:
                        raise
                    self._write(rec, if_match=cur[1])
            except (PreconditionFailed, NotFound) as exc:
                self._lost = True
                raise LeaseLost(f"lease changed under this holder ({type(exc).__name__}): stop") from exc
            except LeaseUnavailable:
                if self.monotonic() >= self._deadline:
                    self._lost = True
                    raise LeaseLost("GCS unreachable past the local deadline: the lease is treated as lost") from None
                raise
            if release:
                self._etag = None
            return dict(rec)

    def renew(self) -> dict:
        return self._update("heartbeat")

    def intent(self, operation: str, min_remaining_s: float = 0.0) -> int:
        """Fencing write before one destructive call; returns the generation (fencing token).
        Refuses when less than `min_remaining_s` of validity would remain after the write."""
        self._update("intent", intent=operation)
        if self.remaining() < min_remaining_s:
            raise LeaseLost(f"less than {min_remaining_s:.0f} s of lease validity left")
        return self.generation

    def ensure(self, min_remaining_s: float = 0.0) -> None:
        with self._lock:
            if self._lost or self._etag is None:
                raise LeaseLost("not held")
            if self.remaining() < min_remaining_s:
                raise LeaseLost(f"less than {min_remaining_s:.0f} s of lease validity left")

    def release(self, outcome: str) -> dict:
        """Logical release by this holder (a conditional overwrite, never a delete)."""
        return self._update("released", release=True, outcome=outcome, extend=False)

    @classmethod
    def adopt(cls, store: Store, ownership: dict, holder: Holder, ttl_s: int, safety_s: int,
              clock: Callable[[], dt.datetime] = utcnow, monotonic: Callable[[], float] = time.monotonic) -> Lease:
        """A later job of the same holder (the cleanup's verify job) takes over the handle, only if
        the object still names the same owner and generation."""
        lease = cls(store, ownership["deployment_id"], holder, ttl_s, safety_s, clock, monotonic)
        cur = lease._read()
        if cur is None:
            raise LeaseLost("no lease object")
        rec, etag = cur
        h = rec.get("holder") or {}
        if rec.get("status") != "held" or h.get("owner_id") != ownership["owner_id"] or \
                rec.get("generation") != ownership["generation"]:
            raise LeaseLost("the lease no longer belongs to this holder")
        if holder.owner_id != ownership["owner_id"]:
            raise LeaseLost("adopting holder must carry the same owner_id")
        lease._etag, lease._record = etag, rec
        now = clock()
        lease._deadline = monotonic() + max(0.0, ((_parse(rec.get("expires_at")) or now) - now).total_seconds()
                                            - safety_s)
        return lease


def read(store: Store, deployment_id: str) -> dict | None:
    """The lease as other actors see it (no ownership)."""
    got = store.get(key_for(deployment_id))
    return json.loads(got[0]) if got else None


def effective_record(store: Store, deployment_id: str) -> dict | None:
    """What a non-holder (the watchdog) must judge: the current record, or, when the object is
    absent, its newest noncurrent version (a deleted lease is not a free lease, T-18). Raises
    LeaseMissing when the object is absent and the history is unreadable (fail closed)."""
    got = store.get(key_for(deployment_id))
    if got:
        return json.loads(got[0])
    try:
        prev = store.previous(key_for(deployment_id))
    except Unavailable as exc:
        raise LeaseMissing(f"lease absent and its history unreadable ({exc})") from exc
    return json.loads(prev) if prev else None


class Heartbeat:
    """Renews the lease every `interval_s` from a thread while a long step (terraform destroy)
    runs; calls `on_lost(reason)` once when the lease is lost or cannot be renewed before the
    local deadline, so the caller can interrupt the step."""

    def __init__(self, lease: Lease, interval_s: float, on_lost: Callable[[str], None],
                 sleep: Callable[[float], bool] | None = None):
        self.lease, self.interval_s, self.on_lost = lease, interval_s, on_lost
        self._stop = threading.Event()
        self._sleep = sleep or self._stop.wait
        self._thread = threading.Thread(target=self._run, name="lease-heartbeat", daemon=True)
        self.renewals = 0
        self.failures: list[str] = []
        self.lost_reason: str | None = None

    def _run(self):
        while not self._stop.is_set():
            if self._sleep(self.interval_s) and self._stop.is_set():
                return
            try:
                self.lease.renew()
                self.renewals += 1
            except LeaseUnavailable as exc:
                self.failures.append(str(exc))
                continue  # retried next interval; _update turns it into LeaseLost past the deadline
            except LeaseLost as exc:
                self.lost_reason = str(exc)
                self.on_lost(self.lost_reason)
                return

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc):
        self._stop.set()
        self._thread.join(timeout=30)
        return False
