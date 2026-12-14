"""Adversarial controls of the CDC checkpoint comparison (A-24a §7; doc 43 §2).

Each scenario builds a small synthetic reference/candidate pair (snapshot rows, change events, current
state, `bronze._cdc_state`, source anchors) and runs it through tools/equivalence/checkpoint.py (not
wired into the functional campaign in A-24a-R2). The A-23 set (adversarial_cdc.py, 14 scenarios) is
unchanged. Evidence class: simulated. No real data, no real system.
"""

from __future__ import annotations

import copy
import hashlib
import json

from tools.equivalence import checkpoint as CK
from tools.equivalence import states as S

CH = "bronze.legacy_mbr_mstr_changes"
CUR = "silver.cdc_current__mbr_mstr"


def _t(rows):
    return {"columns": [], "rows": rows}


def side(offset: int = 0, scale: int = 1, gap: int = 15) -> dict:
    """Snapshot of 3 members at LSN 100, an update (150) and a delete (160); the batch commit is `gap` after
    the last change; the slot is 5 after the commit; the WAL 20 after it. offset/scale: another instance."""
    f = lambda x: x * scale + offset  # noqa: E731
    events = [{"mbr_id": m, "_op": "S", "_lsn": f(100)} for m in ("M1", "M2", "M3")]
    events += [{"mbr_id": "M2", "_op": "U", "_lsn": f(150)}, {"mbr_id": "M3", "_op": "D", "_lsn": f(160)}]
    commit = f(160) + gap * scale
    return {
        CH: _t(events),
        CUR: _t([{"mbr_id": "M1", "_lsn": f(100)}, {"mbr_id": "M2", "_lsn": f(150)}, {"mbr_id": "M3", "_lsn": f(160)}]),
        CK.STATE: _t([{"slot_name": "lakehouse_cdc", "snapshot_lsn": f(100), "last_commit_lsn": commit, "updated_at": {"datetime": "x"}}]),
        CK.ANCHORS: _t([{"slot_name": "lakehouse_cdc", "slot_exists": True, "confirmed_flush_lsn": commit + 5 * scale,
                         "restart_lsn": commit, "current_wal_lsn": commit + 25 * scale, "pending_changes": 0, "pending_transactions": 0}]),
    }


def _state(t: dict) -> dict:
    return t[CK.STATE]["rows"][0]


def view(synced: dict, replayed: dict | None = None) -> dict:
    return CK.side_view(synced, replayed if replayed is not None else copy.deepcopy(synced))


def _cmp(ref_s, cand_s, ref_r=None, cand_r=None):
    r = CK.compare(view(ref_s, ref_r), view(cand_s, cand_r))
    return r["state"], {k: r["details"][k] for k in ("differing", "unknown", "candidate_only_invariant_failures")}


def _mut(fn, **kw):
    t = side(**kw)
    fn(t)
    return t


def _no_anchor(t):
    del t[CK.ANCHORS]


def _null_last(t):
    _state(t)["last_commit_lsn"] = None


def _no_state(t):
    t[CK.STATE]["rows"] = []


def _not_applied(t):
    t[CH]["rows"].pop()            # the delete of M3 never reached bronze
    t[CUR]["rows"].pop()
    _state(t)["last_commit_lsn"] = 158
    t[CK.ANCHORS]["rows"][0].update(pending_changes=1, confirmed_flush_lsn=158)


def _no_events_ahead(t):
    t[CH]["rows"] = [r for r in t[CH]["rows"] if r["_op"] == "S"]
    t[CUR]["rows"] = [{"mbr_id": m, "_lsn": 100} for m in ("M1", "M2", "M3")]


SCENARIOS = [
    ("ADV-CKP-01", "checkpoint ahead: last_commit_lsn beyond the slot's confirmed position and the source WAL", S.DIVERGENT,
     lambda: _cmp(side(), _mut(lambda t: _state(t).update(last_commit_lsn=10_000)))),
    ("ADV-CKP-02", "checkpoint behind: last_commit_lsn before the last applied event", S.DIVERGENT,
     lambda: _cmp(side(), _mut(lambda t: _state(t).update(last_commit_lsn=155)))),
    ("ADV-CKP-03", "wrong snapshot: snapshot_lsn differs from the LSN the snapshot rows carry", S.DIVERGENT,
     lambda: _cmp(side(), _mut(lambda t: _state(t).update(snapshot_lsn=120)))),
    ("ADV-CKP-04", "checkpoint absent on the candidate (no row for the slot)", S.DIVERGENT,
     lambda: _cmp(side(), _mut(_no_state))),
    ("ADV-CKP-05", "event not applied: the delete stays pending in the slot, checkpoint before it", S.DIVERGENT,
     lambda: _cmp(side(), _mut(_not_applied))),
    ("ADV-CKP-06", "replay changes the checkpoint (second sync with no source change moves last_commit_lsn)", S.DIVERGENT,
     lambda: _cmp(side(), side(), cand_r=_mut(lambda t: _state(t).update(last_commit_lsn=_state(t)["last_commit_lsn"] + 1)))),
    ("ADV-CKP-07", "legitimate: another instance (other absolute LSNs and spacing), same order and relations", S.EQUIVALENT,
     lambda: _cmp(side(), side(offset=7_340_032, scale=3))),
    ("ADV-CKP-08", "final state equal but checkpoint wrong (left at the snapshot after the changes were applied)", S.DIVERGENT,
     lambda: _cmp(side(), _mut(lambda t: _state(t).update(last_commit_lsn=100)))),
    ("ADV-CKP-09", "legitimate: commit LSN matching no event, with a different gap after the last event", S.EQUIVALENT,
     lambda: _cmp(side(gap=15), side(gap=900))),
    ("ADV-CKP-10", "null last_commit_lsn on both sides: no position can be established", S.INCONCLUSIVE,
     lambda: _cmp(_mut(_null_last), _mut(_null_last))),
    ("ADV-CKP-11", "checkpoint absent on both sides", S.INCONCLUSIVE,
     lambda: _cmp(_mut(_no_state), _mut(_no_state))),
    ("ADV-CKP-12", "source anchors missing on the candidate: slot and WAL relations unknown, nothing else differs", S.INCONCLUSIVE,
     lambda: _cmp(side(), _mut(_no_anchor))),
    ("ADV-CKP-13", "no change event and checkpoint beyond the snapshot: position not inferable", S.INCONCLUSIVE,
     lambda: _cmp(_mut(_no_events_ahead), _mut(_no_events_ahead))),
    ("ADV-CKP-14", "null last_commit_lsn on the candidate only", S.DIVERGENT,
     lambda: _cmp(side(), _mut(_null_last))),
]


def run_all() -> dict:
    results = []
    for sid, title, expected, fn in SCENARIOS:
        state, details = fn()
        results.append({"id": sid, "title": title, "expected": expected, "state": state, "ok": state == expected,
                        "evidence": "simulated", "details": details})
    body = json.dumps([{k: r[k] for k in ("id", "expected", "state")} for r in results], sort_keys=True).encode()
    return {"schema": "pdr.equivalence-adversarial/1.0", "class": "simulated (synthetic checkpoint fixtures; no real data, no real system)",
            "scenarios": len(results), "all_as_expected": all(r["ok"] for r in results),
            "digest": hashlib.sha256(body).hexdigest(), "results": results}


if __name__ == "__main__":
    out = run_all()
    print(json.dumps({"all_as_expected": out["all_as_expected"], "results": [(r["id"], r["state"], r["ok"]) for r in out["results"]]}, indent=1))
