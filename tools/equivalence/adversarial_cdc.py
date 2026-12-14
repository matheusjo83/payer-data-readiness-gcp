"""Adversarial controls for the CDC and lakehouse comparisons of 0.5-02 (A-23 §9; doc 42).

Each scenario builds a small synthetic reference/candidate pair in the extractor's file format,
runs it through the SAME code the campaign uses (matrix.compare_table with the declared row rules,
matrix.steps_case, compare.dbt_results, compare.aggregates) and checks the expected state.
Evidence class: simulated. No real data, no real system.
"""

from __future__ import annotations

import copy
import hashlib
import json
import tempfile
from pathlib import Path

from tools.equivalence import compare as C
from tools.equivalence import matrix as M
from tools.equivalence import states as S

TABLE = "bronze.legacy_mbr_mstr_changes"
CURRENT = "silver.cdc_current__mbr_mstr"
GOLD = "gold.fct_member_months"
COLS = [{"name": "mbr_id", "type": "VARCHAR", "nullable": True}, {"name": "plan_cd", "type": "VARCHAR", "nullable": True},
        {"name": "_op", "type": "VARCHAR", "nullable": True}, {"name": "_lsn", "type": "BIGINT", "nullable": True},
        {"name": "_seq", "type": "INTEGER", "nullable": True}, {"name": "_commit_ts", "type": "TIMESTAMP WITH TIME ZONE", "nullable": True},
        {"name": "_loaded_at", "type": "TIMESTAMP WITH TIME ZONE", "nullable": True}, {"name": "_run_id", "type": "VARCHAR", "nullable": True}]
CUR_COLS = [COLS[0], COLS[1], {"name": "_snapshot_lsn", "type": "BIGINT", "nullable": True}]
GOLD_COLS = [{"name": "plan_cd", "type": "VARCHAR", "nullable": True}, {"name": "member_months", "type": "BIGINT", "nullable": True}]


def _ev(mbr, plan, op, lsn, seq, run="r1", t="2026-12-14T00:00:00"):
    return {"mbr_id": mbr, "plan_cd": plan, "_op": op, "_lsn": lsn, "_seq": seq, "_commit_ts": {"datetime": t},
            "_loaded_at": {"datetime": t}, "_run_id": run}


def base() -> dict:
    """Reference side: snapshot of 3 members, then an update of M2 and a delete of M3."""
    events = [_ev("M1", "P1", "S", 100, 0), _ev("M2", "P1", "S", 100, 1), _ev("M3", "P2", "S", 100, 2),
              _ev("M2", "P2", "U", 150, 0), _ev("M3", "P2", "D", 160, 0)]
    current = [{"mbr_id": "M1", "plan_cd": "P1", "_snapshot_lsn": 100}, {"mbr_id": "M2", "plan_cd": "P2", "_snapshot_lsn": 100}]
    gold = [{"plan_cd": "P1", "member_months": 12}, {"plan_cd": "P2", "member_months": 12}]
    return {TABLE: (COLS, events), CURRENT: (CUR_COLS, current), GOLD: (GOLD_COLS, gold)}


def _write(root: Path, tables: dict, truncate: str | None = None) -> M.Side:
    d = root / "extract" / "synced"
    d.mkdir(parents=True)
    for name, (cols, rows) in tables.items():
        with open(d / f"{name}.jsonl", "w", encoding="utf-8") as fh:
            n = len(rows) + (1 if name == truncate else 0)   # an incomplete artifact: the header promises one more row
            fh.write(json.dumps({"table": name, "columns": cols, "primary_key": [], "rows": n}) + "\n")
            for r in rows:
                fh.write(json.dumps(r, sort_keys=True) + "\n")
    return M.Side(root)


def _tables_state(ref_t: dict, cand_t: dict, truncate: str | None = None) -> tuple[str, dict]:
    with tempfile.TemporaryDirectory(prefix="pdreq-adv-") as tmp:
        ref, cand = _write(Path(tmp) / "r", ref_t), _write(Path(tmp) / "c", cand_t, truncate)
        try:
            res = [M.compare_table(n, ref, cand, "synced") for n in sorted(set(ref_t) | set(cand_t))]
        except C.Unreadable as e:
            return S.INCONCLUSIVE, {"reason": str(e)}
    eq = all(r["equal"] for r in res)
    return (S.EQUIVALENT if eq else S.DIVERGENT), {"tables_differing": [r["table"] for r in res if not r["equal"]]}


def _mut(fn):
    t = copy.deepcopy(base())
    fn(t)
    return t


def _shift_instance(t):
    """Another Postgres instance: other absolute LSNs (same order), other clock and run id, other row order."""
    cols, ev = t[TABLE]
    t[TABLE] = (cols, list(reversed([{**e, "_lsn": e["_lsn"] * 7 + 90000, "_commit_ts": {"datetime": "2026-12-15T09:00:00"},
                                     "_loaded_at": {"datetime": "2026-12-15T09:00:01"}, "_run_id": "r9"} for e in ev])))
    cc, cur = t[CURRENT]
    t[CURRENT] = (cc, [{**r, "_snapshot_lsn": r["_snapshot_lsn"] * 7 + 90000} for r in reversed(cur)])


def _swap_order(t):
    """Same events, but the update of M2 is placed AFTER the delete of M3 (an ordering change across events)."""
    cols, ev = t[TABLE]
    ev[3]["_lsn"], ev[4]["_lsn"] = 160, 150


SCENARIOS = [
    ("ADV-CDC-01", "missing CDC event (the delete of M3 not captured)", S.DIVERGENT, False,
     lambda: _tables_state(base(), _mut(lambda t: t[TABLE][1].pop(4)))),
    ("ADV-CDC-02", "duplicate CDC event (the update of M2 applied twice)", S.DIVERGENT, False,
     lambda: _tables_state(base(), _mut(lambda t: t[TABLE][1].append(dict(t[TABLE][1][3]))))),
    ("ADV-CDC-03", "value change in an event (plan P2 written as P3)", S.DIVERGENT, False,
     lambda: _tables_state(base(), _mut(lambda t: t[TABLE][1][3].update(plan_cd="P3")))),
    ("ADV-CDC-04", "delete not applied to the current state (M3 still present)", S.DIVERGENT, False,
     lambda: _tables_state(base(), _mut(lambda t: t[CURRENT][1].append({"mbr_id": "M3", "plan_cd": "P2", "_snapshot_lsn": 100})))),
    ("ADV-CDC-05", "wrong update in the current state (M2 kept on P1)", S.DIVERGENT, False,
     lambda: _tables_state(base(), _mut(lambda t: t[CURRENT][1][1].update(plan_cd="P1")))),
    ("ADV-CDC-06", "divergent incremental result (assert_cdc_current_state_matches_full fails on the candidate)", S.DIVERGENT, False,
     lambda: _dbt_state()),
    ("ADV-CDC-07", "wrong aggregate in a gold table (member months 12 -> 11)", S.DIVERGENT, False,
     lambda: _tables_state(base(), _mut(lambda t: t[GOLD][1][1].update(member_months=11)))),
    ("ADV-CDC-08", "extra record (an event the reference never produced)", S.DIVERGENT, False,
     lambda: _tables_state(base(), _mut(lambda t: t[TABLE][1].append(_ev("M9", "P1", "I", 170, 0))))),
    ("ADV-CDC-09", "schema divergence (plan_cd typed INTEGER)", S.DIVERGENT, False,
     lambda: _tables_state(base(), _mut(lambda t: t.__setitem__(TABLE, ([*COLS[:1], {**COLS[1], "type": "INTEGER"}, *COLS[2:]], t[TABLE][1]))))),
    ("ADV-CDC-10", "legitimate difference: other instance (absolute LSNs, commit/load times, run id) and row order", S.EQUIVALENT, True,
     lambda: _tables_state(base(), _mut(_shift_instance))),
    ("ADV-CDC-11", "incomplete artifact (export shorter than its header)", S.INCONCLUSIVE, False,
     lambda: _tables_state(base(), base(), truncate=TABLE)),
    ("ADV-CDC-12", "infrastructure failure (a step timed out on one side)", S.INCONCLUSIVE, False,
     lambda: _steps_state()),
    ("ADV-CDC-13", "event order changed (update after delete: LSN ranks swap, values identical)", S.DIVERGENT, False,
     lambda: _tables_state(base(), _mut(_swap_order))),
    ("ADV-CDC-14", "operational table differs only in timings (bronze._load_log): schema and count compared", S.EQUIVALENT, True,
     lambda: _operational_state()),
]


def _dbt_state():
    ref = {"results": [{"unique_id": "test.p.assert_cdc_current_state_matches_full", "status": "pass", "failures": 0}]}
    cand = {"results": [{"unique_id": "test.p.assert_cdc_current_state_matches_full", "status": "fail", "failures": 3}]}
    r = C.dbt_results(ref, cand)
    return (S.EQUIVALENT if r["equal"] else S.DIVERGENT), r["details"]


def _steps_state():
    steps = [{"side": "reference", "step": "cdc_sync", "kind": "completed", "exit": 0},
             {"side": "candidate", "step": "cdc_sync", "kind": "infrastructure", "exit": None}]
    c = M.steps_case({"steps": steps})
    return c["state"], {"reason": c.get("reason")}


def _operational_state():
    cols = [{"name": "run_id", "type": "VARCHAR", "nullable": True}, {"name": "seconds", "type": "DOUBLE", "nullable": True}]
    ref = {"bronze._load_log": (cols, [{"run_id": "a", "seconds": {"float": "0.12"}}])}
    cand = {"bronze._load_log": (cols, [{"run_id": "b", "seconds": {"float": "0.31"}}])}
    return _tables_state(ref, cand)


def run_all() -> dict:
    results = []
    for sid, title, expected, legit, fn in SCENARIOS:
        state, details = fn()
        results.append({"id": sid, "title": title, "expected": expected, "state": state, "ok": state == expected,
                        "legitimate_difference": legit, "evidence": "simulated", "details": details})
    body = json.dumps([{k: r[k] for k in ("id", "expected", "state")} for r in results], sort_keys=True).encode()
    return {"schema": "pdr.equivalence-adversarial/1.0", "class": "simulated (synthetic CDC/lakehouse fixtures in the extractor format; "
            "no real data, no real system)", "scenarios": len(results), "all_as_expected": all(r["ok"] for r in results),
            "digest": hashlib.sha256(body).hexdigest(), "results": results}


if __name__ == "__main__":
    out = run_all()
    print(json.dumps({"all_as_expected": out["all_as_expected"], "results": [(r["id"], r["state"], r["ok"]) for r in out["results"]]}, indent=1))
