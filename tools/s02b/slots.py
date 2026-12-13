"""C13, replication slot removal, verified before access is revoked (A-17 §3; doc 36 §3.3).

Safe order (fixed):
1. stop the CDC consumer (no active walsender on the slots);
2. connectivity check as `postgres` (classified; infrastructure ends the case as not verifiable);
3. list the slots (name, plugin, active, active_pid, wal_status, retained bytes) and compare with
   the expected set; an expected slot that is absent is recorded (`object_missing` precondition),
   never counted as a successful drop;
4. drop each slot as its owner identity first (the CDC user, which has REPLICATION), then as
   `postgres` on a privilege refusal; an active slot (55006) is not forced here: the consumer
   must be stopped, and terminating a backend is a separate, recorded decision;
5. list again (none left; no walsender for those slots) and check connectivity again;
6. only then revoke REPLICATION and the connector role (C12). Revoking first would leave the
   owner unable to connect or drop, and the slot would keep WAL until the instance is deleted.

`run` takes injected callables, so the order and the classification are tested offline.
"""

from __future__ import annotations

from typing import Callable

from tools.s02b import errors as E

LIST_SLOTS_SQL = ("SELECT slot_name, plugin, slot_type, active, active_pid, wal_status, "
                  "pg_wal_lsn_diff(pg_current_wal_lsn(), restart_lsn)::bigint AS retained_bytes FROM pg_replication_slots ORDER BY 1")
WALSENDERS_SQL = "SELECT count(*) FROM pg_stat_replication"
DROP_SQL = "SELECT pg_drop_replication_slot(%s)"


def run(connect_check: Callable[[], str], list_slots: Callable[[], tuple[str, list[dict]]],
        drop: Callable[[str, str], str], walsenders: Callable[[], tuple[str, int | None]],
        expected: list[str], owner: str = "cdc", fallback: str = "postgres") -> dict:
    """`connect_check()` -> class; `list_slots()` -> (class, rows); `drop(slot, as_user)` -> class;
    `walsenders()` -> (class, count)."""
    rec: dict = {"order": ["consumer stopped (caller)", "connectivity", "list", "drop", "verify", "then revoke (C12)"],
                 "expected": sorted(expected), "drops": []}
    before = connect_check()
    rec["connectivity_before"] = before
    if before != E.OK:
        return {**rec, "result": "not_verifiable", "outcome": "not_measured", "status": "not_collected",
                "reason": f"connectivity before removal: {before}" + (" (infrastructure)" if E.is_infrastructure(before) else "")}
    cls, rows = list_slots()
    if cls != E.OK:
        return {**rec, "result": "not_verifiable" if E.is_infrastructure(cls) else "failed",
                "outcome": "not_measured" if E.is_infrastructure(cls) else "failed",
                "status": "not_collected" if E.is_infrastructure(cls) else "failed", "reason": f"listing slots: {cls}"}
    rec["slots_before"] = rows
    if not rows and not expected:
        return {**rec, "result": "not_measured", "outcome": "not_measured", "status": "not_collected",
                "reason": "no slot existed and none was expected: nothing to remove, nothing proven"}
    present = {r["slot_name"] for r in rows}
    rec["missing_expected"] = sorted(set(expected) - present)
    for r in rows:
        name = r["slot_name"]
        if r.get("active"):
            rec["drops"].append({"slot": name, "class": E.OBJECT_IN_USE, "by": None,
                                 "note": "active: consumer not stopped; not forced (terminating a backend is a separate decision)"})
            continue
        got = drop(name, owner)
        entry = {"slot": name, "class": got, "by": owner}
        if got == E.SQL_PERMISSION_DENIED:
            got2 = drop(name, fallback)
            entry.update(owner_refused=True, by=fallback, **{"class": got2})
        rec["drops"].append(entry)
    cls2, rows2 = list_slots()
    ws_cls, ws = walsenders()
    after = connect_check()
    rec.update(connectivity_after=after, slots_after=rows2 if cls2 == E.OK else None, walsenders_after=ws if ws_cls == E.OK else None)
    if cls2 != E.OK or after != E.OK:
        return {**rec, "result": "not_verifiable", "outcome": "not_measured", "status": "partial",
                "reason": f"verification after removal: listing {cls2}, connectivity {after}"}
    left = [r["slot_name"] for r in rows2]
    rec["left"] = left
    infra = [d for d in rec["drops"] if E.is_infrastructure(d["class"])]
    bad = [d for d in rec["drops"] if d["class"] not in (E.OK, E.OBJECT_MISSING) and not E.is_infrastructure(d["class"])]
    if left or bad:
        return {**rec, "result": "failed", "outcome": "failed", "status": "failed",
                "reason": f"slots left: {left}; drop failures: {[(d['slot'], d['class']) for d in bad]}"}
    if infra:
        return {**rec, "result": "not_verifiable", "outcome": "not_measured", "status": "partial",
                "reason": "a drop failed for an infrastructure reason; none left afterwards, but the drop itself is unproven"}
    if rec["missing_expected"]:
        return {**rec, "result": "partial", "outcome": "partial", "status": "partial",
                "reason": f"expected slots absent before removal: {rec['missing_expected']}"}
    if ws:
        return {**rec, "result": "partial", "outcome": "partial", "status": "partial", "reason": f"{ws} walsender(s) still connected"}
    return {**rec, "result": "passed", "outcome": "passed", "status": "observed"}
