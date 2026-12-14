"""Semantic comparison of the CDC checkpoint (A-24a §7; doc 43 §2).

A-24a-R2: delivered as an offline comparator with simulated controls only. It is NOT wired into the
functional matrix campaign (no B-CDC-CHECKPOINT case, no source-anchor extraction) in this delivery;
no functional campaign has validated it formally.

Upstream (ingestion/cdc_legacy.py) keeps one row per slot in `bronze._cdc_state`:
`snapshot_lsn` (the slot's creation LSN, which every snapshot row carries as `_lsn`, op 'S') and
`last_commit_lsn` (the commit LSN of the last transaction read in the last batch that carried
changes; written in the same lakehouse transaction as the changes). The incremental dbt models use
`max(_lsn)` of their table as watermark. After a batch the slot is advanced to the last commit read,
also past transactions with no captured change, so the slot may be ahead of the checkpoint; the
checkpoint may never be ahead of the slot or of the source's WAL.

Absolute LSNs belong to one Postgres instance and are never compared across sides. Each side is
reduced to a DESCRIPTOR of order and equality relations: where the checkpoint sits among that side's
own events and anchors (counts of events before/after, rank of the snapshot LSN among the side's LSN
values, relations to the watermark, to the slot's confirmed position and to the source's current WAL
position, pending changes in the slot) and whether a replay changed it. Absolute equality is used only
WITHIN one side (synced vs replayed state of the same instance).

A relation that cannot be established from the evidence is "unknown": the checkpoint is never given
an invented position. Comparison: any known field differing -> divergent; otherwise any unknown field
-> inconclusive; otherwise equivalent. Per-side invariants are reported too, so a wrong checkpoint is
never hidden behind a final state that happens to be equal.
"""

from __future__ import annotations

STATE = "bronze._cdc_state"
ANCHORS = "source._cdc_anchors"
SLOT = "lakehouse_cdc"
UNKNOWN = "unknown"


def _int(v):
    if v is None:
        return None
    if isinstance(v, dict) and "int" in v:
        return int(v["int"])
    if isinstance(v, bool):
        return None
    return int(v) if isinstance(v, int) else None


def _rows(tables: dict, name: str):
    t = tables.get(name)
    return None if t is None else t["rows"]


def event_lsns(tables: dict) -> tuple[list[int], list[int]]:
    """(snapshot LSNs of op 'S' rows, LSNs of change events I/U/D/T) over every bronze change table."""
    snap, ev = [], []
    for name, t in tables.items():
        if not name.startswith("bronze.legacy_") or not name.endswith("_changes"):
            continue
        for r in t["rows"]:
            lsn = _int(r.get("_lsn"))
            if lsn is None:
                continue
            (snap if r.get("_op") == "S" else ev).append(lsn)
    return snap, ev


def watermark(tables: dict):
    vals = [_int(r.get("_lsn")) for n, t in tables.items() if n.startswith("silver.cdc_current__") for r in t["rows"]]
    vals = [v for v in vals if v is not None]
    return max(vals) if vals else None


def descriptor(tables: dict) -> dict:
    """Order/equality description of one side's checkpoint at one phase (no absolute LSN inside)."""
    rows = _rows(tables, STATE)
    if rows is None:
        return {"present": False, "reason": "bronze._cdc_state not exported"}
    mine = [r for r in rows if r.get("slot_name") == SLOT]
    d = {"present": bool(mine), "state_rows": len(rows), "slot_rows": len(mine)}
    if len(mine) != 1:
        return d
    s, last = _int(mine[0].get("snapshot_lsn")), _int(mine[0].get("last_commit_lsn"))
    d["nulls"] = sorted(k for k, v in (("snapshot_lsn", s), ("last_commit_lsn", last)) if v is None)
    snap, ev = event_lsns(tables)
    d["events"] = len(ev)
    d["snapshot_rows"] = len(snap)
    # snapshot boundary
    if s is None or not snap:
        d["snapshot_boundary"] = UNKNOWN
    else:
        d["snapshot_boundary"] = "equals_snapshot_rows" if set(snap) == {s} else "differs_from_snapshot_rows"
    every = sorted(set(snap) | set(ev))
    d["snapshot_rank"] = every.index(s) if s is not None and s in every else UNKNOWN
    d["events_before_snapshot"] = sum(1 for x in ev if x <= s) if s is not None else UNKNOWN
    # checkpoint among the side's own events
    if last is None:
        for k in ("events_up_to_checkpoint", "events_after_checkpoint", "checkpoint_position", "checkpoint_vs_snapshot"):
            d[k] = UNKNOWN
    else:
        d["events_up_to_checkpoint"] = sum(1 for x in ev if x <= last)
        d["events_after_checkpoint"] = sum(1 for x in ev if x > last)
        d["checkpoint_vs_snapshot"] = ("equal" if s == last else "after" if s is not None and last > s else
                                       "before" if s is not None else UNKNOWN)
        if ev:
            d["checkpoint_position"] = "at_or_after_last_event" if last >= max(ev) else "before_last_event"
        elif s is not None and last == s:
            d["checkpoint_position"] = "at_snapshot_no_events"
        else:
            d["checkpoint_position"] = UNKNOWN   # no event to place it against: never invent a position
    # incremental watermark
    w = watermark(tables)
    if w is None or last is None:
        d["watermark_vs_checkpoint"] = UNKNOWN
        d["watermark_is_last_event"] = UNKNOWN
    else:
        d["watermark_vs_checkpoint"] = "not_after" if w <= last else "after"
        d["watermark_is_last_event"] = (w == max(every)) if every else UNKNOWN
    # source anchors (slot and WAL of this side's own Postgres)
    a = _rows(tables, ANCHORS)
    if not a or last is None:
        for k in ("slot_exists", "checkpoint_vs_slot", "checkpoint_vs_source_wal", "pending_changes"):
            d[k] = UNKNOWN
    else:
        x = a[0]
        flush, wal, pend = _int(x.get("confirmed_flush_lsn")), _int(x.get("current_wal_lsn")), _int(x.get("pending_changes"))
        d["slot_exists"] = bool(x.get("slot_exists"))
        d["checkpoint_vs_slot"] = UNKNOWN if flush is None else ("not_ahead" if last <= flush else "ahead")
        d["checkpoint_vs_source_wal"] = UNKNOWN if wal is None else ("not_ahead" if last <= wal else "ahead")
        d["pending_changes"] = UNKNOWN if pend is None else pend
    return d


def _abs(tables: dict):
    rows = [r for r in (_rows(tables, STATE) or []) if r.get("slot_name") == SLOT]
    if len(rows) != 1:
        return None
    return (_int(rows[0].get("snapshot_lsn")), _int(rows[0].get("last_commit_lsn")))


def invariants(d: dict) -> list[str]:
    """Upstream's own guarantees for one side; a failure is a finding even if both sides agree."""
    bad = []
    if not d.get("present"):
        return ["checkpoint absent"]
    if d.get("slot_rows") != 1:
        bad.append("not exactly one checkpoint row for the slot")
    if d.get("nulls"):
        bad.append("null checkpoint field: " + ",".join(d["nulls"]))
    if d.get("snapshot_boundary") == "differs_from_snapshot_rows":
        bad.append("snapshot_lsn differs from the LSN of the snapshot rows")
    if d.get("events_before_snapshot") not in (0, UNKNOWN):
        bad.append("change events at or before the snapshot LSN")
    if isinstance(d.get("events_after_checkpoint"), int) and d["events_after_checkpoint"] > 0:
        bad.append("applied events after the checkpoint (checkpoint behind)")
    if d.get("checkpoint_vs_slot") == "ahead":
        bad.append("checkpoint ahead of the slot's confirmed position")
    if d.get("checkpoint_vs_source_wal") == "ahead":
        bad.append("checkpoint ahead of the source WAL")
    if isinstance(d.get("pending_changes"), int) and d["pending_changes"] > 0:
        bad.append("changes still pending in the slot after the sync")
    if d.get("watermark_vs_checkpoint") == "after":
        bad.append("incremental watermark after the checkpoint")
    return bad


COMPARED = ("present", "state_rows", "slot_rows", "nulls", "events", "snapshot_rows", "snapshot_boundary", "snapshot_rank",
            "events_before_snapshot", "events_up_to_checkpoint", "events_after_checkpoint", "checkpoint_vs_snapshot",
            "checkpoint_position", "watermark_vs_checkpoint", "watermark_is_last_event", "slot_exists", "checkpoint_vs_slot",
            "checkpoint_vs_source_wal", "pending_changes", "replay_changed_checkpoint")


def side_view(synced: dict, replayed: dict | None) -> dict:
    d = descriptor(synced)
    if replayed is None:
        d["replay_changed_checkpoint"] = UNKNOWN
        return d
    a, b = _abs(synced), _abs(replayed)
    # absolute equality WITHIN one instance only
    d["replay_changed_checkpoint"] = UNKNOWN if a is None or b is None else (a != b)
    d["replayed"] = descriptor(replayed)
    return d


def compare(ref: dict, cand: dict) -> dict:
    """ref/cand: side_view() results. Returns {"state", "details"} with states of tools.equivalence.states.

    divergent: a field known on both sides differs, or the candidate breaks an invariant the reference
    keeps (a wrong checkpoint is never equivalent, whatever the final state); inconclusive: no field
    differs but a field is unknown on one side, or a required field is unknown on both, or the
    checkpoint is absent on both sides; equivalent otherwise."""
    from tools.equivalence import states as S
    differing, unknown = [], []
    for k in COMPARED:
        x, y = ref.get(k, UNKNOWN), cand.get(k, UNKNOWN)
        if x == UNKNOWN and y == UNKNOWN:
            if k in _REQUIRED:
                unknown.append(k)
        elif x == UNKNOWN or y == UNKNOWN:
            unknown.append(k)
        elif x != y:
            differing.append(k)
    inv = {"reference": invariants(ref), "candidate": invariants(cand)}
    for side, d in (("reference", ref), ("candidate", cand)):
        if d.get("replay_changed_checkpoint") is True:
            inv[side].append("replay changed the checkpoint")
    only_candidate = sorted(set(inv["candidate"]) - set(inv["reference"]))
    if not ref.get("present") and not cand.get("present"):
        state = S.INCONCLUSIVE
        unknown = ["present (absent on both sides)"]
    elif differing or only_candidate:
        state = S.DIVERGENT
    elif unknown:
        state = S.INCONCLUSIVE
    else:
        state = S.EQUIVALENT
    return {"state": state, "details": {"differing": differing, "unknown": unknown, "invariants": inv,
                                        "candidate_only_invariant_failures": only_candidate,
                                        "reference_invariant_failures_shared": sorted(set(inv["reference"]) & set(inv["candidate"])),
                                        "reference": ref, "candidate": cand}}


# fields that must be known on at least one side for a decision; an unknown here is inconclusive
_REQUIRED = {"snapshot_boundary", "checkpoint_position", "checkpoint_vs_slot", "checkpoint_vs_source_wal", "pending_changes",
             "replay_changed_checkpoint", "events_after_checkpoint"}
