"""A deterministic, synthetic S-02B run record (offline rehearsal; no cloud, no database).

It exercises the real decision code (privileges, slots, revocation, wal_guard) with fake probes
and fixed numbers. The numbers are invented for the rehearsal and are labelled `simulated`
everywhere; they are not predictions of Cloud SQL behaviour. Used by the tests and by
`python3 tools/s02b/synthetic.py --out tests/fixtures/s02b/cec-simulated.json`.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))

from eef.core.checkpoints import CHECKPOINTS  # noqa: E402
from tools.s02b import errors as E  # noqa: E402
from tools.s02b import privileges as P  # noqa: E402
from tools.s02b import revocation as R  # noqa: E402
from tools.s02b import slots as SL  # noqa: E402
from tools.s02b import wal_guard as W  # noqa: E402

T0 = "2026-01-01T00:00:00Z"


def _at(minute: float) -> str:
    m = int(minute)
    s = int(round((minute - m) * 60))
    return f"2026-01-01T{m // 60:02d}:{m % 60:02d}:{s:02d}Z"


def privileges() -> dict:
    plain = {"rolname": "legacy", "rolsuper": False, "rolinherit": True, "rolcreaterole": False, "rolcreatedb": False,
             "rolcanlogin": True, "rolreplication": True, "rolbypassrls": False}
    admin_api = dict(plain, rolcreaterole=True, rolcreatedb=True)
    denied = {k: {"ok": False, "sqlstate": "42501"} for k in P.DENIED_OPERATIONS}
    a = P.evaluate_role(admin_api, [("cloudsqlsuperuser", 1)], dict(denied, create_role={"ok": True, "sqlstate": None}))
    b = P.evaluate_role(plain, [], denied)
    c = P.evaluate_role(dict(plain, rolname="cdc-sa"), [("cloudsqliamserviceaccount", 1)], denied)
    variants = {"A": {**a, "attributes": admin_api}, "B": {**b, "attributes": plain}, "C": {**c, "attributes": plain}}
    return {"variants": variants, "comparison": P.compare_variants({"A": a, "B": b, "C": c})}


def slots() -> dict:
    state = {"rows": [{"slot_name": "lakehouse_cdc", "plugin": "wal2json", "slot_type": "logical", "active": False,
                       "active_pid": None, "wal_status": "reserved", "retained_bytes": 26_000}]}

    def drop(name, user):
        state["rows"] = [r for r in state["rows"] if r["slot_name"] != name]
        return E.OK
    return SL.run(lambda: E.OK, lambda: (E.OK, list(state["rows"])), drop, lambda: (E.OK, 0), expected=["lakehouse_cdc"],
                  owner="legacy")


def revocation(denial_after: float) -> dict:
    clock = {"t": 0.0}

    def probe(name):
        if name == "control":
            return E.OK
        if name == "fresh_proxy_new_connection" and clock["t"] >= denial_after:
            return E.CONNECTOR_AUTHZ_DENIED
        return E.OK
    tr = R.run(probe, lambda: True, lambda: clock["t"], lambda s: clock.__setitem__("t", clock["t"] + s))
    return R.evaluate(tr)


def wal() -> dict:
    g = W.GIB
    rate = 3.0 * g / 3600  # simulated workload rate, invented for the rehearsal
    samples = [W.Sample(t=i * 30, disk_quota_bytes=10 * g, disk_used_bytes=int(2.2 * g + i * 30 * rate), database_bytes=int(0.3 * g),
                        slots=[{"slot_name": "lakehouse_cdc", "active": False, "wal_status": "reserved", "retained_bytes": int(i * 30 * rate)}])
               for i in range(21)]
    last = W.assess(samples, mode="simulate")
    return {"interval_s": 30, "samples": [{"t": s.t, "retained_bytes": W.retained_total(s)} for s in samples],
            "rate": W.growth_rate(samples, W.Thresholds()), "last_assessment": last,
            "context": "simulated: invented rate for the rehearsal; not a prediction"}


def run_record() -> dict:
    plan = {"preflight": (0, 1), "lease_acquisition": None, "provisioning": (1, 9), "post_provision_inventory": (9, 9.5),
            "effective_configuration": (9.5, 10), "execution_start": (10, 10), "execution_sampling": (12, 22),
            "functional_tests": (10, 48), "failure_recovery_tests": None, "evidence_export_before_cleanup": (48, 53),
            "cleanup": (53, 56), "post_cleanup_audit": (56, 58), "financial_reconciliation": None}
    cps = {}
    for name in CHECKPOINTS:
        p = plan.get(name)
        if p is None:
            cps[name] = {"status": "not_applicable" if name in ("lease_acquisition", "failure_recovery_tests") else "pending",
                         "limitations": ["no lease in a temporary spike project" if name == "lease_acquisition" else
                                         "restart cases are not in S-02B scope (measured in S-02)" if name == "failure_recovery_tests" else
                                         "definitive cost read by the owner after the billing delay"]}
        else:
            cps[name] = {"status": "observed", "started_at": _at(p[0]), "ended_at": _at(p[1]), "duration_s": round((p[1] - p[0]) * 60)}
    reps = [revocation(d) for d in (65.0, 80.0, 70.0)]
    sql = {"outcome": "passed", "finding": "simulated: new session slot creation refused 42501; existing session refused at its next decoding call"}
    w = wal()
    return {"mode": "simulated",
            "experiment": {"id": "S-02B-SIM", "summary": "offline rehearsal of the S-02B battery with fake probes (simulated)",
                           "window": {"start": T0, "end": _at(58)}},
            "checkpoints": cps,
            "events": [{"at": _at(m), "name": n} for m, n in ((0, "watcher started (T0)"), (2, "budget created before the instance"),
                                                               (9, "instance RUNNABLE"), (48, "no new case after this point"),
                                                               (53, "cleanup started"), (56, "cleanup finished"))],
            "privileges": privileges(), "c13": slots(),
            "c12": {"sql_attribute": sql, "connector": reps, "distribution": R.distribution(reps)},
            "wal": w,
            "failures": [{"id": "S02B-SIM-F1", "description": "simulated: the health gate failed once (proxy not listening) and was retried",
                          "status": "observed", "recovery": "gate passed on retry; revocation started only after it", "evidence": "simulated"}],
            "cleanup": {"verified_by": "simulated inventory after cleanup", "started_at": _at(53), "finished_at": _at(56),
                        "residuals": {"instances_left": 0, "service_accounts_left": 0}},
            "costs": {"estimate_usd": 0.12},
            "commit": "b232b6d",  # baseline of the A-17 preparation (synthetic run)
            "sources": [{"path": "tools/s02b/synthetic.py", "sha256": "0" * 64, "note": "synthetic generator; digest not meaningful"}],
            "limitations": ["Monitoring and audit fragments come from the synthetic GCP fixtures of eef/fixtures/gcp"]}


def raw_inputs() -> dict:
    fx = REPO / "eef" / "fixtures" / "gcp"
    return {k: json.loads((fx / f"{k}.json").read_text()) for k in ("cloud_sql", "monitoring", "iam", "logging_audit")}


def main(argv=None) -> int:
    from tools.s02b import evidence
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    doc = evidence.build(run_record(), raw_inputs())
    Path(a.out).parent.mkdir(parents=True, exist_ok=True)
    Path(a.out).write_text(json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=False) + "\n")
    print(a.out)
    return 0


if __name__ == "__main__":
    sys.exit(main())
