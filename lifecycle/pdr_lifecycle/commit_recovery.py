"""A COMMIT whose reply is lost: find out what happened, never guess (doc 107; gap L06 of doc 104).

The original project showed, with DuckDB 1.5.6 and 2.0.1, a PostgreSQL catalog and local files, that DuckLake gives the writer **the same
error** whether the catalog committed or not, and deletes the files of the write in both cases. After a commit that did happen, the
catalog then names files that are gone, and the table cannot be read. So here the kind of error decides nothing. The rules:

1. Each write carries a key, stored in the catalog by the same transaction (in DuckLake, the message of the snapshot).
2. After **any** error, a new connection asks the catalog. Present is final. Absent counts only when no session can still commit, and when
   the history still reaches back to the start of the write.
3. `settle` writes again only after a proven absence, with the same key, a bounded number of times. Everything else stops.
4. A committed write whose files are gone is `DAMAGED`. Nothing writes on top of it: `recover` needs a person's name, goes back to the
   state before the write and writes again, and refuses if somebody else has written since.
5. `clean` removes a file only if no snapshot names it, nothing is unsettled, no session is open and the file is old enough.

A single writer, by the lease of `lease.py`, is a precondition and not something this module gives. Nothing here knows DuckDB: `View` is what
an adapter has to answer. **No adapter for DuckLake exists yet**, and nothing here was run on Cloud Storage or Cloud SQL (doc 107 §5).
Idea of the key and of the way back: `spikes/engine/lost_commit.py` of the original project at the provisional commit f930b4f (MIT License,
Copyright (c) 2026 Matheus Julio de Oliveira); written again.
"""

from __future__ import annotations

import re
import time
from dataclasses import dataclass, field
from typing import Callable, ContextManager, Iterable, Protocol

ABSENT, WHOLE, DAMAGED, UNKNOWN = "absent", "whole", "damaged", "unknown"
COMMITTED, NOT_COMMITTED, NEEDS_RECONCILIATION = "committed", "not_committed", "needs_reconciliation"
_KEY = re.compile(r"[A-Za-z0-9][A-Za-z0-9._/:-]{0,199}")  # no '#': it separates the steps of a recovery


class View(Protocol):
    """Answers from the catalog and the store, through a connection opened for this look. Any failure to answer must raise."""

    def snapshots(self) -> list[tuple[int, str | None]]: ...           # (id, key), oldest first, all that are kept
    def missing(self, snapshot: int) -> list[tuple[str, int]]: ...      # files of the table at that snapshot that are gone or changed: (path, added by)
    def referenced(self) -> set[str]: ...                               # files named by any kept snapshot
    def quiet(self) -> bool: ...                                        # no session is left that could still commit


Connect = Callable[[], ContextManager[View]]  # a new connection, closed after each look: one left open would be a session that is not over


@dataclass(frozen=True)
class Look:
    state: str
    reason: str = ""
    snapshot: int | None = None
    next_key: str = ""


@dataclass
class Outcome:
    status: str
    reason: str
    writes: int = 0
    snapshot: int | None = None
    damaged: bool = False
    errors: list[str] = field(default_factory=list)  # class names only: a message can hold a credential


def _step(key: str, stored: str | None) -> tuple[str, int] | None:
    """What a stored key is for this write: ("write", n) or ("restore", n); None when it is not ours."""
    if stored == key:
        return "write", 0
    m = re.fullmatch(re.escape(key) + r"#(restore|again)-([1-9][0-9]*)", stored or "")
    return m and ({"restore": "restore", "again": "write"}[m[1]], int(m[2]))


def _judge(view: View, key: str, since: int) -> Look:
    snaps = view.snapshots()
    mine = [(i, *s) for i, k in snaps if (s := _step(key, k))]
    if len({s[1:] for s in mine}) != len(mine):
        return Look(UNKNOWN, "the same key was committed more than once")
    if not snaps or snaps[0][0] > since:
        return Look(UNKNOWN, "the history no longer reaches the start of the write")
    gone = view.missing(snaps[-1][0])
    if mine:
        last, kind, n = mine[-1]
        if [p for p, by in gone if by == last]:
            return Look(DAMAGED, "committed, and files of it are gone", last)
        if kind == "write":
            return Look(WHOLE, "in the catalog, with its files", last)
    if gone:
        return Look(UNKNOWN, "the table is damaged by another write: nothing may be written on top")
    return Look(ABSENT, "", None, f"{key}#again-{mine[-1][2]}" if mine else key)


def look(view: View, key: str, since: int) -> Look:
    """`since`: the newest snapshot when the write was first started, recorded before it. Only `WHOLE` is final while a session is open:
    for the rest, a commit still under way could change the answer, so the catalog is read again after the sessions are seen to be over."""
    if not _KEY.fullmatch(key):
        raise ValueError("invalid key")
    got = _judge(view, key, since)
    if got.state == WHOLE:
        return got
    if not view.quiet():
        return Look(UNKNOWN, "a session can still commit")
    return _judge(view, key, since)


def _ask(connect: Connect, key: str, since: int, looks: int, pause: Callable[[int], None]) -> Look:
    """Each look opens its own connection. Unknown is asked again, a bounded number of times."""
    got = Look(UNKNOWN, "never asked")
    for n in range(looks):
        if n:
            pause(n)
        try:
            with connect() as view:
                got = look(view, key, since)
        except ValueError:
            raise
        except Exception as exc:  # noqa: BLE001 - no answer is not an answer
            got = Look(UNKNOWN, f"the catalog did not answer: {type(exc).__name__}")
        if got.state != UNKNOWN:
            break
    return got


def _pause(n: int) -> None:
    time.sleep(min(30.0, 0.5 * 2 ** n))


def settle(connect: Connect, key: str, write: Callable[[str], object], *, since: int, writes: int = 3, looks: int = 5,
           pause: Callable[[int], None] = _pause) -> Outcome:
    """Make one intended write be there exactly once, or say why that is not known. `write(key)` runs one whole transaction."""
    out = Outcome(NEEDS_RECONCILIATION, "")
    told = False
    while True:
        got = _ask(connect, key, since, looks, pause)
        out.reason, out.snapshot, out.damaged = got.reason, got.snapshot, got.state == DAMAGED
        if got.state == WHOLE:
            out.status = COMMITTED
        elif got.state == ABSENT and told:
            out.reason = "the write was reported as done and is not in the catalog"
        elif got.state == ABSENT and out.writes >= writes:
            out.status, out.reason = NOT_COMMITTED, f"not in the catalog after {out.writes} attempts"
        elif got.state == ABSENT:
            out.writes += 1
            try:
                write(got.next_key)
                told = True
            except Exception as exc:  # noqa: BLE001 - the kind of error does not say whether it committed
                out.errors.append(type(exc).__name__)
            continue
        return out


def recover(connect: Connect, key: str, restore: Callable[[str, int], object], write: Callable[[str], object], *, since: int,
            approved_by: str, rounds: int = 3, **kw) -> Outcome:
    """For a `DAMAGED` write only. `restore(key, snapshot)` makes the table again, in one transaction, as it was at that snapshot."""
    if not approved_by.strip():
        raise ValueError("a recovery needs the name of who approved it")
    errors: list[str] = []
    restores = 0
    while True:
        got = _ask(connect, key, since, kw.get("looks", 5), kw.get("pause", _pause))
        if got.state != DAMAGED:
            out = settle(connect, key, write, since=since, **kw)
            if out.damaged:
                errors += out.errors
                continue
            out.errors = errors + out.errors
            return out
        stop = Outcome(NEEDS_RECONCILIATION, "", 0, got.snapshot, True, errors)
        if restores == rounds:
            stop.reason = f"still damaged after {rounds} restores"
            return stop
        try:
            with connect() as view:
                snaps = view.snapshots()
                before = max((i for i, k in snaps if i < got.snapshot and not _step(key, k)), default=None)
                if [i for i, k in snaps if i > got.snapshot and not _step(key, k)]:
                    stop.reason = "somebody else has written since: going back would lose that"
                elif before is None or view.missing(before):
                    stop.reason = "the state before the write is not whole"
        except Exception as exc:  # noqa: BLE001
            stop.reason = f"the catalog did not answer: {type(exc).__name__}"
        if stop.reason:
            return stop
        n = 1 + max(s[1] for _, k in snaps if (s := _step(key, k)))
        restores += 1
        try:
            restore(f"{key}#restore-{n}", before)
        except Exception as exc:  # noqa: BLE001 - asked again, as after any write
            errors.append(type(exc).__name__)


def clean(connect: Connect, present: Iterable[tuple[str, float]], delete: Callable[[str], object], *, unsettled: Iterable[str],
          min_age_s: float) -> dict:
    """Remove files that no snapshot names. `present`: (path, age in seconds). `unsettled`: keys of writes started and not known to have ended."""
    waiting, out = list(unsettled), {"deleted": [], "kept": {}}

    def refuse(path: str, age: float) -> str:  # asked again for each file, just before it
        if waiting:
            return "a write is not settled"
        if age < min_age_s:
            return "too recent"
        try:
            with connect() as view:
                if not view.quiet():
                    return "a session can still commit"
                return "a snapshot names it" if path in view.referenced() else ""
        except Exception as exc:  # noqa: BLE001
            return f"the catalog did not answer: {type(exc).__name__}"

    for path, age in present:
        why = refuse(path, age)
        if why:
            out["kept"][path] = why
        else:
            delete(path)
            out["deleted"].append(path)
    return out
