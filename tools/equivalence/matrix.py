"""0.5-02 equivalence matrix: comparisons of the local pipeline campaign, repetition, and the 30-row
matrix (doc 42; doc 08 §2). Reads the campaign work directories (tools/equivalence/pipeline.py) and
the harness run records (tools/equivalence/run.py); publishes through EEF-20 persist() and
safe_publish.

    python3 tools/equivalence/matrix.py --rounds DIR1 DIR2 --harness REC1 REC2 [--control REC] --out DIR

Units are kept apart: a TABLE comparison feeds a CASE (one criterion, one state); CASES feed the
SUBRESULTS of a matrix ROW (local / cloud scope); a ROW has one state. Counts of tables, cases and
rows are never added together.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.equivalence import compare as C  # noqa: E402
from tools.equivalence import contract as K  # noqa: E402
from tools.equivalence import normalize as N  # noqa: E402
from tools.equivalence import provenance as P  # noqa: E402
from tools.equivalence import states as S  # noqa: E402

VERSION = "0.2.0"
SPEC = Path(__file__).with_name("matrix_spec.json")
LAKE_RULES = ["load-operational-columns", "lsn-ordinal", "operational-tables"]
PHASES = ("seed", "initial", "synced", "replayed")


# ---------------------------------------------------------------- reading a side ---------------
def read_jsonl(path: Path) -> dict:
    with open(path, encoding="utf-8") as fh:
        first = fh.readline()
        if not first:
            raise C.Unreadable(f"{path.name}: empty export")
        head = json.loads(first)
        rows = [json.loads(ln) for ln in fh if ln.strip()]
    if len(rows) != head["rows"]:
        raise C.Unreadable(f"{path.name}: {len(rows)} rows, header says {head['rows']} (incomplete artifact)")
    return {"columns": head["columns"], "rows": rows, "primary_key": head.get("primary_key", [])}


class Side:
    def __init__(self, data_dir: Path):
        self.data = Path(data_dir)
        self._ranks: dict = {}

    def tables(self, phase: str) -> dict[str, Path]:
        d = self.data / "extract" / phase
        return {p.name[:-6]: p for p in sorted(d.glob("*.jsonl"))} if d.is_dir() else {}

    def ranks(self, phase: str) -> dict:
        if phase not in self._ranks:
            lsn_tables = {}
            for name, p in self.tables(phase).items():
                if name.startswith(("bronze.legacy_", "silver.cdc_current__")):
                    lsn_tables[name] = read_jsonl(p)
            self._ranks[phase] = N.lsn_ranks(lsn_tables)
        return self._ranks[phase]

    def report(self, name: str):
        p = self.data / name
        if not p.is_file():
            raise C.Unreadable(f"{name} missing")
        try:
            return json.loads(p.read_text())
        except ValueError:
            raise C.Unreadable(f"{name} is not JSON") from None


def _freeze(o):
    return json.dumps(o, sort_keys=True)


def compare_table(name: str, ref: Side, cand: Side, phase: str, ref_phase: str | None = None) -> dict:
    """One table of one phase (the reference side may use another phase: replay checks)."""
    rp, cp = ref.tables(ref_phase or phase).get(name), cand.tables(phase).get(name)
    if rp is None or cp is None:
        if rp is None and cp is None:
            raise C.Unreadable(f"{name}: absent on both sides")
        return {"table": name, "equal": False, "missing_on": "candidate" if cp is None else "reference"}
    a, b = read_jsonl(rp), read_jsonl(cp)
    out = {"table": name}
    if name.startswith("legacy."):
        rules, key = [], a["primary_key"] or None
        na, nb, ca, cb = a, b, {}, {}
    else:
        rules, key = LAKE_RULES, None
        na, ca = N.table_rows(name, a, rules, ref.ranks(ref_phase or phase))
        nb, cb = N.table_rows(name, b, rules, cand.ranks(phase))
    out["normalization"] = {"rules": rules, "reference": ca, "candidate": cb}
    if "row_count_only" in na:
        sch = [(c["name"], c["type"]) for c in na["columns"]] == [(c["name"], c["type"]) for c in nb["columns"]]
        out.update(equal=sch and na["row_count_only"] == nb["row_count_only"], level="schema + row count (operational-tables)",
                   rows=[na["row_count_only"], nb["row_count_only"]], schema_equal=sch)
        return out
    r = C.tables(na, nb, key=key)
    d = r["details"]
    out["empty_both"] = not a["rows"] and not b["rows"]
    out.update(equal=r["equal"], level=r["level"], rows=[d["rows"]["records_reference"], d["rows"]["records_candidate"]],
               missing_in_candidate=d["rows"]["missing_in_candidate"], extra_in_candidate=d["rows"]["extra_in_candidate"],
               duplicates=[d["rows"]["duplicates_reference"], d["rows"]["duplicates_candidate"]], schema_equal=d["schema_equal"],
               null_violations=len(d["null_violations"]))
    if not d["schema_equal"]:
        out["schema"] = d["schema"]
    if key:
        out["key"] = d["key"]
    return out


# ---------------------------------------------------------------- case definitions -------------
def sel(phase: str, *prefixes: str, exclude: tuple[str, ...] = ()):
    def pick(side: Side) -> list[str]:
        return [n for n in side.tables(phase) if n.startswith(prefixes) and not n.startswith(exclude)]
    return pick


IDENTITY = ("gold.identity_", "gold.member_xref", "gold.pbm_persons", "gold.pbm_duplicate_pairs")
CASES = [
    # id, dimension, inventory row, title, phase, selector or kind, criterion
    ("B-PG-SEED", "A", "INV-01", "local legacy Postgres after the generator (seed 42): every table, by primary key", "seed",
     sel("seed", "legacy."), "identical schema, types, nullability, row multisets and keys per table"),
    ("B-SOURCE-FINAL", "A", "INV-19", "local legacy Postgres after the change batch (seed 42, as-of 2026-09-28, 300 events)", "synced",
     sel("synced", "legacy."), "identical tables after inserts, updates and deletes"),
    ("B-CDC-SNAPSHOT", "A", "INV-02", "bronze change tables after the CDC snapshot", "initial",
     sel("initial", "bronze.legacy_"), "identical snapshot rows (op S) after the declared CDC rules"),
    ("B-CDC-EVENTS", "A", "INV-02", "bronze change tables after the incremental sync (snapshot + I/U/D events, order as LSN ordinals)",
     "synced", sel("synced", "bronze.legacy_"), "identical event multisets incl. op, sequence and LSN order"),
    ("B-CDC-CURRENT", "A", "INV-02", "incremental current state (silver.cdc_current__*) after the sync", "synced",
     sel("synced", "silver.cdc_current__"), "identical current state per table"),
    ("B-CDC-RECONCILE", "C", "INV-02", "cdc_reconcile.json (lakehouse current state vs Postgres, row by row)", None,
     ("report", "cdc_reconcile.json"), "identical report and zero differences on both sides"),
    ("B-CDC-REPLAY", "D", "INV-02", "second CDC sync with no source change (replay / idempotence)", None,
     ("replay",), "on each side no bronze table changes; replayed state identical across sides"),
    ("B-INCREMENTAL-DBT", "C", "INV-19", "incremental dbt build of the current-state models + assert_cdc_current_state_matches_full", None,
     ("dbt", "dbt_run_results_incr.json"), "same nodes, status and failures"),
    ("B-CHANGE-BATCH-TEST", "C", "INV-19", "scripts/change_batch_test.py (repeatability of the change batch)", None,
     ("log", "change_batch_test"), "identical outcome lines and exit code"),
    ("C-BRONZE-PBM", "A", "INV-03", "bronze PBM feed tables in the lakehouse", "initial", sel("initial", "bronze.pbm_"),
     "identical tables after the declared load rules"),
    ("C-LAKEHOUSE-STATE", "A", "INV-03", "every lakehouse table and view after the initial load and dbt (operational tables: schema and count)",
     "initial", sel("initial", "bronze.", "silver.", "gold."), "identical per table"),
    ("C-DBT-RESULTS", "C", "INV-04", "dbt build (models and tests not depending on FHIR or terminology sources)", None,
     ("dbt", "dbt_run_results_full.json"), "same nodes, status and failures"),
    ("C-DBT-MODELS", "A", "INV-04", "dbt staging and mart outputs (non-identity)", "initial",
     sel("initial", "silver.stg_", "gold.dim_", "gold.fct_", "gold.dq_", "gold.provider_attribution", "gold.quality_"),
     "identical model outputs"),
    ("C-SPLINK", "A", "INV-05", "identity resolution outputs (Splink 5.0.0 and deterministic matches, people, xref, review queue)",
     "initial", sel("initial", *IDENTITY), "identical identity outputs"),
    ("C-DEDUP", "A", "INV-20", "deduplication outputs (dedupe quality, PBM duplicate pairs, Splink PBM duplicates) and source duplicates",
     "initial", sel("initial", "gold.identity_dedupe_quality", "gold.pbm_duplicate_pairs", "gold.identity_pbm_duplicates_splink",
                    "legacy.mbr_mstr"), "identical outputs and duplicate counts"),
    ("C-VIEWS-LEGACY", "B", "INV-09", "SQL on FHIR ViewDefinition outputs over the legacy-derived resources (gold.vd_legacy__*)", "initial",
     sel("initial", "gold.vd_legacy__"), "identical view rows"),
    ("B-FHIR-LEGACY", "B", "INV-07", "legacy-derived FHIR resources prepared for publication (gold.fhir_* CARIN/PDex models)", "initial",
     sel("initial", "gold.fhir_coverage", "gold.fhir_explanation_of_benefit", "gold.fhir_organization", "gold.fhir_patient",
         "gold.fhir_prior_authorization", exclude=("gold.fhir_explanation_of_benefit_basis",)), "identical resource rows"),
    ("B-PROVIDER-ACCESS-DATA", "B", "INV-12", "Provider Access / P2P data marts (attribution, groups, consent, basis EOB, P2P revocation)",
     "initial", sel("initial", "gold.provider_attribution", "gold.fhir_provider_group", "gold.fhir_provider_consent",
                    "gold.fhir_explanation_of_benefit_basis", "gold.fhir_p2p_consent_revocation"), "identical mart rows"),
]
CASE_INDEX = {c[0]: c for c in CASES}


def steps_case(round_res: dict) -> dict:
    """Upstream step outcomes per side: the same steps must complete with the same exit codes."""
    by = {}
    infra = []
    for s in round_res["steps"]:
        by.setdefault(s["side"], {})[s["step"]] = s["exit"]
        if s["kind"] != "completed":
            infra.append(f"{s['side']}:{s['step']}")
    base = {"id": "C-PIPELINE-STEPS", "title": "upstream pipeline steps complete with the same exit codes on both sides",
            "dimension": "C", "inventory": "INV-03", "comparator": "exit code per step", "criterion": "identical exit codes, all steps run",
            "normalization": [], "evidence": "measured"}
    if infra or "interrupted" in round_res and round_res["interrupted"]:
        return {**base, "state": S.INCONCLUSIVE, "reason": f"infrastructure: {infra or 'interrupted'}"}
    ref, cand = by.get("reference", {}), by.get("candidate", {})
    equal = ref == cand and len(ref) > 0
    return {**base, "state": S.EQUIVALENT if equal else S.DIVERGENT,
            "result": {"equal": equal, "level": "functional", "details": {"reference": ref, "candidate": cand}}}


def run_case(cid: str, ref: Side, cand: Side, round_res: dict, logs: Path) -> dict:
    _id, dim, inv, title, phase, how, criterion = CASE_INDEX[cid]
    base = {"id": cid, "title": title, "dimension": dim, "inventory": inv, "criterion": criterion, "evidence": "measured"}
    try:
        if callable(how):
            names = sorted(set(how(ref)) | set(how(cand)))
            if not names:
                raise C.Unreadable("no table selected on either side")
            tables = [compare_table(n, ref, cand, phase) for n in names]
            equal = all(t["equal"] for t in tables)
            res = {"equal": equal, "level": "structural + semantic (tables)", "details": {
                "tables": len(tables), "tables_equal": sum(t["equal"] for t in tables),
                "rows_reference": sum(t.get("rows", [0, 0])[0] for t in tables),
                "rows_candidate": sum(t.get("rows", [0, 0])[1] for t in tables),
                "tables_empty_on_both_sides": sorted(t["table"] for t in tables if t.get("empty_both")),
                "per_table": tables}}
            comparator = "tables (schema, types, nullability, multiset, duplicates" + (", keys)" if names[0].startswith("legacy.") else ")")
            norm = [] if all(n.startswith("legacy.") for n in names) else LAKE_RULES
        elif how[0] == "report":
            a, b = ref.report(how[1]), cand.report(how[1])
            res = C.json_semantic(a, b)
            zero = all(t.get("only_in_source") == 0 and t.get("only_in_lakehouse") == 0 for t in a + b)
            res["details"]["zero_differences_both_sides"] = zero
            res["equal"] = res["equal"] and zero
            comparator, norm = "json_semantic", []
        elif how[0] == "dbt":
            res = C.dbt_results(ref.report(how[1]), cand.report(how[1]))
            comparator, norm = "dbt_results", []
        elif how[0] == "log":
            def log(side):
                p = logs / f"{side}.{how[1]}.log"
                if not p.is_file():
                    raise C.Unreadable(f"{p.name} missing")
                return N.text(p.read_text(), ["trailing-whitespace"])[0]
            ex = {s["side"]: s["exit"] for s in round_res["steps"] if s["step"] == how[1]}
            res = C.logs_outcomes(log("reference"), log("candidate"), ex.get("reference"), ex.get("candidate"))
            comparator, norm = "logs_outcomes", ["trailing-whitespace"]
        elif how[0] == "replay":
            per_side = {}
            for name, side in (("reference", ref), ("candidate", cand)):
                names = [n for n in side.tables("replayed") if n.startswith("bronze.legacy_")]
                if not names:
                    raise C.Unreadable("no replayed tables")
                diffs = [n for n in names if not compare_table(n, side, side, "replayed", ref_phase="synced")["equal"]]
                per_side[name] = {"tables": len(names), "changed_by_replay": diffs}
            cross = [compare_table(n, ref, cand, "replayed") for n in sorted(set(n for n in ref.tables("replayed") if n.startswith("bronze.legacy_")))]
            equal = not per_side["reference"]["changed_by_replay"] and not per_side["candidate"]["changed_by_replay"] and all(t["equal"] for t in cross)
            res = {"equal": equal, "level": "behavioural (idempotence)", "details": {"per_side": per_side,
                                                                                   "cross_side_tables_equal": sum(t["equal"] for t in cross),
                                                                                   "cross_side_tables": len(cross)}}
            comparator, norm = "tables within each side (synced vs replayed) and across sides", LAKE_RULES
        else:
            raise ValueError(how)
    except C.Unreadable as e:
        return {**base, "state": S.INCONCLUSIVE, "reason": f"comparison could not decide: {e}", "comparator": "-", "normalization": []}
    return {**base, "state": S.EQUIVALENT if res["equal"] else S.DIVERGENT, "comparator": comparator, "normalization": norm, "result": res}


def round_cases(round_dir: Path) -> tuple[list[dict], dict]:
    res = json.loads((round_dir / "campaign.json").read_text())
    ref, cand = Side(Path(res["sides"]["reference"]["data"])), Side(Path(res["sides"]["candidate"]["data"]))
    cases = [steps_case(res)] + [run_case(c[0], ref, cand, res, round_dir / "logs") for c in CASES]
    return cases, res


def repeat_compare(r1: Path, r2: Path) -> dict:
    """Repeat control: the same side in two independent rounds (ref1 vs ref2, cand1 vs cand2)."""
    a, b = json.loads((r1 / "campaign.json").read_text()), json.loads((r2 / "campaign.json").read_text())
    out = {}
    for side in ("reference", "candidate"):
        s1, s2 = Side(Path(a["sides"][side]["data"])), Side(Path(b["sides"][side]["data"]))
        per = {}
        for phase in PHASES:
            names = sorted(set(s1.tables(phase)) | set(s2.tables(phase)))
            diff = [n for n in names if not compare_table(n, s1, s2, phase)["equal"]]
            per[phase] = {"tables": len(names), "differing": diff}
        for rep in ("cdc_reconcile.json", "dbt_run_results_full.json", "dbt_run_results_incr.json"):
            x, y = s1.report(rep), s2.report(rep)
            same = C.dbt_results(x, y)["equal"] if rep.startswith("dbt") else C.json_semantic(x, y)["equal"]
            per[rep] = {"equal": same}
        out[side] = per
    return out


# ---------------------------------------------------------------- matrix rows -----------------
def row_state(subs: list[dict]) -> str:
    states = [s["state"] for s in subs]
    for st in (S.DIVERGENT, S.BLOCKED, S.INCONCLUSIVE, S.NOT_EXECUTED):
        if st in states:
            return st
    if states and all(s == S.NOT_APPLICABLE for s in states):
        return S.NOT_APPLICABLE
    return S.EQUIVALENT if states else S.NOT_EXECUTED


def build_matrix(spec: dict, cases_by_id: dict[str, list[dict]]) -> list[dict]:
    """cases_by_id: case id -> [case in round 1, case in round 2, ...]."""
    rows = []
    for r in spec["rows"]:
        subs = []
        for s in r["subresults"]:
            sub = {k: v for k, v in s.items() if k != "cases"}
            if s.get("cases"):
                found = [c for cid in s["cases"] for c in cases_by_id.get(cid, [])]
                if not found:
                    sub.update(state=S.NOT_EXECUTED, reason="no run produced these cases")
                else:
                    sub["state"] = row_state([{"state": c["state"]} for c in found])
                    sub["cases"] = sorted({c["id"] for c in found})
                    sub["evidence"] = sorted({c["evidence"] for c in found})
            subs.append(sub)
        row = {k: v for k, v in r.items() if k != "subresults"}
        row["subresults"] = subs
        row["state"] = row_state(subs)
        row["evidence"] = sorted({e for s in subs for e in s.get("evidence", [])}) or ["none"]
        rows.append(row)
    return rows


def matrix_verdict(rows: list[dict]) -> dict:
    as_cases = [{"id": r["id"], "state": r["state"], "evidence": "measured" if "measured" in r["evidence"] else
                 (r["evidence"][0] if r["evidence"] != ["none"] else "none"), "gate": r.get("unblock_gate")} for r in rows]
    v = S.aggregate(as_cases)
    v["unit"] = "matrix rows (functionalities)"
    return v


# ---------------------------------------------------------------- record and publication -------
def _now() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def artifact_digests(data: Path) -> dict:
    """Raw artifacts of one side (before any normalization): per extract phase a listing digest, per report a SHA-256."""
    out = {}
    for phase in PHASES:
        d = data / "extract" / phase
        if d.is_dir():
            out[f"extract/{phase}"] = P.listing_digest({f.name: P.sha256_file(f) for f in sorted(d.glob("*.jsonl"))})
    for rep in ("cdc_reconcile.json", "dbt_run_results_full.json", "dbt_run_results_incr.json"):
        if (data / rep).is_file():
            out[rep] = P.sha256_file(data / rep)
    return out


def round_record(cases: list[dict], res: dict, label: str) -> dict:
    pin = P.pinned()
    meta_steps = [{k: s[k] for k in ("side", "step", "kind", "exit", "seconds", "log_sha256")} for s in res["steps"]]
    rec = {"schema": K.SCHEMA,
           "run": {"id": res["run_id"], "label": label, "harness_version": VERSION, "window": {"start": res["started_at"], "end": res["finished_at"]},
                   "host": "local developer machine (not GCP)", "cleanup": res["cleanup"], "inventory": res["inventory"], "steps": meta_steps,
                   "elapsed_seconds_by_side": {s: round(sum(x["seconds"] for x in res["steps"] if x["side"] == s), 1) for s in ("reference", "candidate")},
                   "artifacts": {s: artifact_digests(Path(res["sides"][s]["data"])) for s in ("reference", "candidate")}},
           "baseline": {**pin, "verified": res["environment"]["upstream"]},
           "candidate": {"kind": "GCP pipeline runtime image (local build)", "image": res["sides"]["candidate"]["image"],
                         "image_id": res["sides"]["candidate"]["image_id"]},
           "seeds": {"generator": 42, "pbm_feed": 42, "change_batch": 42, "as_of": "2026-09-28", "PYTHONHASHSEED": "0",
                     "splink_u_sampling": "42 (upstream model, threads 1)"},
           "dataset": {"class": "regenerated", "note": "legacy and PBM data generated by upstream's generators with fixed seeds on each "
                                                      "side (same seed, same parameters); no Synthea data (generator image blocked)"},
           "configuration": {"dbt_selection": "--exclude source:fhir+ source:terminology+", "change_batch": "300 events, --duration 0",
                             "databases": "legacy Postgres 16.16 + wal2json 2.7 (pdrgcp/legacy-db:0.3.0-local), DuckLake catalog postgres:16 (lock digest)",
                             "networks": "one internal Docker network per side (no egress)", "duckdb_extensions": res["environment"]["extensions"]},
           "versions": {"reference_image": res["sides"]["reference"]["image"], "reference_image_id": res["sides"]["reference"]["image_id"],
                        "python_both": "3.12.16", "duckdb_both": "1.5.6"},
           "dependencies": {"lock": "tools/equivalence/reference-requirements.lock", "lock_sha256": P.sha256_file(ROOT / "tools/equivalence/reference-requirements.lock")},
           "cases": cases, "verdict": S.aggregate(cases),
           "provenance": {"harness": {"path": "tools/equivalence", "version": VERSION}, "spec_sha256": P.sha256_file(SPEC)},
           "limitations": ["local run on one developer machine; not a GCP run, no evidence of Cloud SQL, GCS or Cloud Run behaviour",
                           "the local Postgres represents the CDC source only; DuckLake on a local directory is not GCS",
                           "dbt models depending on FHIR (Synthea) or terminology sources were not built",
                           "equivalence of these cases does not imply equivalence of the whole pipeline"]}
    errs = K.validate(rec)
    if errs:
        raise ValueError("round record invalid: " + "; ".join(errs))
    return rec


def to_cec(rows: list[dict], verdict: dict, rounds: list[dict], commit: str) -> dict:
    tests = []
    for r in rows:
        ev = "measured" if "measured" in r["evidence"] else "none"
        o, s = S.cec_pair(r["state"], ev)
        tests.append({"id": r["id"], "title": f"{r['component']}: {r['functionality']}"[:200], "outcome": o, "status": s,
                      "finding": f"{r['state']} ({S.DOC08_CLASS[r['state']]}); subresults: "
                                 + "; ".join(f"{x['scope']}={x['state']}" for x in r["subresults"])})
    start = min(x["run"]["window"]["start"] for x in rounds)
    end = max(x["run"]["window"]["end"] for x in rounds)
    left = sum(len(x["run"]["cleanup"]["left"]["containers"]) + len(x["run"]["cleanup"]["left"]["networks"]) for x in rounds)
    return {
        "schema": "pdr.cec/1.0",
        "experiment": {"id": "EQ-0.5-02", "title": "0.5-02 local functional-equivalence matrix (PostgreSQL/CDC, lakehouse/dbt)",
                       "kind": "rehearsal", "authorization": "A-23", "collection_mode": "live",
                       "classification": {"status": "partial", "summary": f"local offline matrix; global verdict {verdict['state']} over 30 rows; no cloud"},
                       "window": {"start": start, "end": end}},
        "provider": {"name": "local", "region": {"value": None, "status": "not_applicable", "note": "local run, no cloud region"}},
        "application": {"repository": "payer-data-readiness-gcp", "version": "0.5-02", "commit": commit,
                        "upstream": {"tag": P.pinned()["tag"], "commit": P.pinned()["commit"]}},
        "lifecycle": {"checkpoints": [
            {"name": "preflight", "status": "observed", "source": "reference environment verified (clone, suite, image, lock, extensions)"},
            {"name": "functional_tests", "status": "partial", "source": "two independent local rounds", "limitations": ["blocked rows did not run"]},
            {"name": "cleanup", "status": "observed", "source": "run-labelled containers, anonymous volumes and networks removed; inventories before and after"},
            {"name": "financial_reconciliation", "status": "not_applicable", "source": "no cloud resource", "limitations": ["local run; no cost incurred"]}]},
        "tests": tests, "metrics": [],
        "costs": {"original_currency": "USD", "entries": [{"kind": "billed_gross", "value": {"value": None, "status": "not_applicable",
                                                                                          "note": "no cloud call and no cloud resource"}, "currency": "USD"}],
                  "reconciliation": {"status": "not_applicable", "next_reading": "none: no cloud resource"}},
        "cleanup": {"status": "observed", "verified_by": "docker ps -a / network ls by the run label, inventories before and after",
                    "started_at": end, "finished_at": end,
                    "residuals": [{"key": "resources_left", "value": {"value": left, "status": "observed", "unit": "count"}}]},
        "provenance": {"sources": [{"path": "tools/equivalence/matrix.py", "sha256": P.sha256_file(Path(__file__)), "role": "original"},
                                   {"path": "tools/equivalence/matrix_spec.json", "sha256": P.sha256_file(SPEC), "role": "original"},
                                   {"path": "upstream.lock", "sha256": P.sha256_file(ROOT / "upstream.lock"), "role": "original"}],
                       "transformations": ["campaign extracts -> table comparisons -> cases -> matrix rows (tools/equivalence/matrix.py)"],
                       "generator": {"name": "tools.equivalence.matrix", "version": VERSION}},
        "limitations": ["local runs on one developer machine; no GCP behaviour is shown",
                        "a row is equivalent only if all its subresults are; blocked cloud subresults keep their rows blocked",
                        "measured rounds: 2; harness cases re-run with the reference image (Python 3.12.16) and a host venv control (3.12.15)"],
    }


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=Path, nargs="+", required=True)
    ap.add_argument("--harness", type=Path, nargs="*", default=[], help="run-record.json files of tools/equivalence/run.py")
    ap.add_argument("--control", type=Path, default=None, help="run-record.json of the host venv control")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--staging", type=Path, required=True)
    ap.add_argument("--failed", action="append", default=[], help="RUN_ID=reason of a run kept on record but not used (A-23 §10)")
    a = ap.parse_args(argv)
    import subprocess
    commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short=12", "HEAD"], capture_output=True, text=True).stdout.strip()
    spec = json.loads(SPEC.read_text())
    cases_by_id: dict[str, list[dict]] = {}
    round_recs, campaigns = [], []
    for i, rd in enumerate(a.rounds, 1):
        cases, res = round_cases(rd)
        round_recs.append(round_record(cases, res, f"round {i}"))
        campaigns.append(res)
        for c in cases:
            cases_by_id.setdefault(c["id"], []).append(c)
    harness = [json.loads(p.read_text()) for p in a.harness]
    for h in harness:
        for c in h["cases"]:
            if c["evidence"] != "none":
                cases_by_id.setdefault(c["id"], []).append(c)
    control = json.loads(a.control.read_text()) if a.control else None
    repeat = {"runs_not_used": [dict(zip(("run", "reason"), f.split("=", 1))) for f in a.failed],
              "campaign": repeat_compare(a.rounds[0], a.rounds[1]) if len(a.rounds) > 1 else None,
              "harness": [{"run": h["run"]["id"], "verdict": h["verdict"]["counts"]} for h in harness],
              "harness_cases_identical": (len(harness) > 1 and all(
                  _freeze({k: v for k, v in x.items() if k != "runs"}) == _freeze({k: v for k, v in y.items() if k != "runs"})
                  for x, y in zip(harness[0]["cases"], harness[1]["cases"]))),
              "rounds_case_states": [{c["id"]: c["state"] for c in r["cases"]} for r in round_recs],
              "venv_control": None if not control else {
                  "run": control["run"]["id"], "python": control["versions"].get("reference_python"),
                  "same_states_as_image_reference": all(
                      {c["id"]: c["state"] for c in control["cases"]}.get(c["id"]) == c["state"] for c in harness[0]["cases"]) if harness else None}}
    rows = build_matrix(spec, cases_by_id)
    verdict = matrix_verdict(rows)
    matrix = {"schema": "pdr.equivalence-matrix/1.0", "generated_by": f"tools.equivalence.matrix {VERSION}",
              "baseline": P.pinned(), "rows": rows, "verdict": verdict,
              "counts": {"rows_by_state": dict(Counter(r["state"] for r in rows)),
                         "cases_by_state_per_round": [r["verdict"]["counts"] for r in round_recs],
                         "note": "rows, cases and tables are different units and are never added together"}}
    cec = to_cec(rows, verdict, round_recs, commit or "0000000")
    from tools.eef import eef as cli
    from tools.equivalence import adversarial_cdc
    from tools.security import safe_publish as SP
    from tools.security.evidence_sanitizer import EvidenceSanitizer
    san = EvidenceSanitizer()

    def gen(stage: Path) -> None:
        san.persist(matrix, stage / "matrix.json")
        for i, r in enumerate(round_recs, 1):
            san.persist(r, stage / f"run-record-round{i}.json")
        for h in harness:
            san.persist(h, stage / f"harness-record-{h['run']['id']}.json")
        if control:
            san.persist(control, stage / f"harness-control-{control['run']['id']}.json")
        san.persist(repeat, stage / "repetition.json")
        san.persist(adversarial_cdc.run_all(), stage / "adversarial-cdc-simulated.json")
        san.persist(cec, stage / "cec.json")
        errs = cli.write_report(json.loads((stage / "cec.json").read_text()), stage / "report", "gcp", ["tools/equivalence/matrix.py"])
        if errs:
            raise SP.PublishRefused(f"report generation refused by the kit ({len(errs)} contract error(s))")
        san.persist({"sanitization": san.report(), "note": "counts per kind only"}, stage / "SANITIZATION-REPORT.json")

    res = SP.publish(gen, a.out, san, staging_root=a.staging, manifest_dirs=("report",))
    print(json.dumps({"verdict": verdict["state"], "rows": matrix["counts"]["rows_by_state"],
                      "cases_round": matrix["counts"]["cases_by_state_per_round"], "published": res.get("files")}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
