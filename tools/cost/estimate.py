#!/usr/bin/env python3
"""Price the scenarios in cost/cost-model.json with cost/prices.<region>.json.

Standard library only. Offline. Quantities are arithmetic expressions over the
scenario's parameters; anything else is rejected. Exit code 1 if a scenario with
an allocation exceeds it after contingency, 2 on a model error (including an
inconsistent budget). Prints and writes per-category and per-class breakdowns and a
summary: C1 failure envelopes, control-plane coverage and the hour-versus-day
decomposition (docs/06-cost-model.md).

Usage:
    python tools/cost/estimate.py [--model cost/cost-model.json] [--json OUT]
                                  [--set SCENARIO.PARAM=VALUE ...]
"""

from __future__ import annotations

import argparse
import ast
import json
import operator
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]

_OPS = {
    ast.Add: operator.add,
    ast.Sub: operator.sub,
    ast.Mult: operator.mul,
    ast.Div: operator.truediv,
    ast.USub: operator.neg,
}


class ModelError(Exception):
    pass


def evaluate(expr: str, params: dict[str, float]) -> float:
    """Evaluate an arithmetic expression over named parameters, nothing else."""

    def walk(node: ast.AST) -> float:
        if isinstance(node, ast.Expression):
            return walk(node.body)
        if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
            return float(node.value)
        if isinstance(node, ast.Name):
            if node.id not in params:
                raise ModelError(f"unknown parameter {node.id!r} in {expr!r}")
            return float(params[node.id])
        if isinstance(node, ast.BinOp) and type(node.op) in _OPS:
            return _OPS[type(node.op)](walk(node.left), walk(node.right))
        if isinstance(node, ast.UnaryOp) and type(node.op) in _OPS:
            return _OPS[type(node.op)](walk(node.operand))
        raise ModelError(f"unsupported syntax in {expr!r}")

    return walk(ast.parse(expr, mode="eval"))


CLASSES = {"permanent", "permanent-share", "temporary", "idle", "residual", "forgotten"}


def check_budget(model: dict) -> list[str]:
    """The approved budget (Q-07, Q-08) must stay internally consistent."""

    b = model.get("budget") or {}
    lines = b.get("lines") or {}
    out = []
    total = round(sum(v["limit"] for v in lines.values()), 6)
    if total != b.get("cumulative_limit_usd"):
        out.append(f"budget lines sum to {total}, not the cumulative limit {b.get('cumulative_limit_usd')}")
    c1 = lines.get("c1") or {}
    if round(c1.get("operational_target", 0) + c1.get("emergency_margin", 0), 6) != c1.get("limit"):
        out.append("C1 target plus emergency margin differs from the C1 limit")
    if (lines.get("reserve") or {}).get("authorized") is not False:
        out.append("the reserve line must be marked not authorized")
    return out


C1_ENVELOPES = {
    "planned": [],
    "rule1_failure": ["c1_failure_overrun"],
    "forged_registry_cap_6h": ["c1_age_cap_path"],
    "simultaneous_failures_cap_6h": ["c1_age_cap_missed_run", "residual_soft_delete_7d"],
    "forged_registry_cap_5h": ["c1_age_cap_5h"],
    "simultaneous_failures_cap_5h": ["c1_age_cap_5h_missed_run", "residual_soft_delete_7d"],
    "partial_provisioning_then_full_run": ["c1_partial_provisioning"],
    "billing_delay_only_no_watchdog": ["billing_delay_24h"],
}


def check_derivations(model: dict) -> list[str]:
    """Every failure scenario's extra hours follow from its stated timing (no hand-typed figures)."""

    out = []
    for name, sc in model["scenarios"].items():
        d = sc.get("derivation")
        if not d:
            continue
        expected = evaluate(d["formula"], {k: v for k, v in d.items() if k != "formula"})
        if abs(expected - sc["params"]["extra_h"]) > 1e-9:
            out.append(f"{name}: extra_h {sc['params']['extra_h']} but its derivation gives {expected}")
    return out


def cap_study(result: dict, model: dict, prices: dict) -> dict:
    """C1 caps side by side (third brief §2): the five deadlines, the useful window, the failure
    paths and their cost against the C1 target and limit. Durations are hypotheses [H]."""

    cs = model.get("cap_study")
    if not cs:
        return {}
    c1 = model["budget"]["lines"]["c1"]
    planned = result["scenarios"]["c1_smoke"]["total"]
    residue = result["scenarios"][cs["residue_scenario"]]["total"]
    reaction = cs["watchdog_interval_h"] + cs["max_invocation_delay_h"] + cs["discovery_h"]
    out = {}
    for cap in cs["caps_h"]:
        def timeline(missed: int) -> dict:
            t2 = cap + reaction + cs["watchdog_interval_h"] * missed
            t3 = t2 + cs["cleanup_exec_h"]
            t5 = t3 + cs["async_deletion_h"]
            return {"T1_stop_new_activities_h": round(cap - cs["campaign_cleanup_reserve_h"], 4),
                    "T2_cleanup_start_h": round(t2, 4), "T3_cleanup_done_h": round(t3, 4),
                    "T4_absence_verified_h": round(t5 + cs["verification_h"], 4),
                    "T5_costs_cease_h": round(t5, 4)}

        def priced(extra_h: float) -> float:
            s = json.loads(json.dumps(model["scenarios"][cs["cost_template"]]))
            s["params"]["extra_h"] = extra_h
            return price_scenario("cap", s, prices, model["contingency"])["total"]

        one, two = timeline(0), timeline(cs["missed_invocations_simultaneous"])
        forged = round(planned + priced(one["T5_costs_cease_h"] - cs["c1_window_h"]), 4)
        simult = round(planned + priced(two["T5_costs_cease_h"] - cs["c1_window_h"]) + residue, 4)
        # Fifth brief §4.1: a held lease defers rule 2 by up to lease_deferral_h (watchdog
        # LEASE_DEFERRAL_H). The selection happens at the first run after cap + deferral.
        defer = cs.get("lease_deferral_h", 0)
        held = round(planned + priced(one["T5_costs_cease_h"] + defer - cs["c1_window_h"]), 4)
        held_simult = round(planned + priced(two["T5_costs_cease_h"] + defer - cs["c1_window_h"]) + residue, 4)
        useful = round(one["T1_stop_new_activities_h"] - cs["provisioning_h"], 4)
        out[str(cap)] = {
            "cap_h": cap, "reaction_h": round(reaction, 4),
            "useful_window_h": useful,
            "planned_window_fits": one["T1_stop_new_activities_h"] >= cs["c1_window_h"],
            "stress_window_fits": one["T1_stop_new_activities_h"] >= cs["stress_window_h"],
            "deadlines_single_failure": one, "deadlines_simultaneous_failures": two,
            "forged_registry_or_lease_total": forged, "forged_margin_to_limit": round(c1["limit"] - forged, 4),
            "simultaneous_failures_total": simult, "simultaneous_margin_to_limit": round(c1["limit"] - simult, 4),
            "simultaneous_within_limit": simult <= c1["limit"],
            "lease_deferral_h": defer,
            "held_lease_deferred_costs_cease_h": round(one["T5_costs_cease_h"] + defer, 4),
            "held_lease_deferred_total": held, "held_lease_deferred_margin_to_limit": round(c1["limit"] - held, 4),
            "held_lease_deferred_simultaneous_costs_cease_h": round(two["T5_costs_cease_h"] + defer, 4),
            "held_lease_deferred_simultaneous_total": held_simult,
            "held_lease_deferred_simultaneous_margin_to_limit": round(c1["limit"] - held_simult, 4),
        }
    return out


def summarize(result: dict, model: dict, prices: dict) -> dict:
    """Derived figures the brief asks for (§8, second brief §4): C1 envelopes, stress cases beyond
    the contingency, control-plane coverage and the hour-versus-day decomposition."""

    sc = result["scenarios"]
    c1 = model["budget"]["lines"]["c1"]
    planned = sc["c1_smoke"]["total"]
    envelopes = {}
    for name, parts in C1_ENVELOPES.items():
        total = round(planned + sum(sc[p]["total"] for p in parts), 4)
        envelopes[name] = {"total": total, "within_target": total <= c1["operational_target"],
                           "within_limit": total <= c1["limit"], "parts": ["c1_smoke", *parts]}
    stress = {}
    for name, spec in (model.get("stress") or {}).items():
        if not isinstance(spec, dict):
            continue
        s = json.loads(json.dumps(model["scenarios"][spec["scenario"]]))
        s["params"].update(spec["set"])
        priced = price_scenario(name, s, prices, model["contingency"])
        stress[name] = {"total": priced["total"], "set": spec["set"], "within_target": priced["total"] <= c1["operational_target"],
                        "within_limit": priced["total"] <= c1["limit"]}
    month = sc["bootstrap_month"]["total"]
    hour, day = sc["one_hour_running"], sc["one_day_1x"]
    pipe_h = sum(item["cost"] for item in hour["lines"] if item["name"].startswith("Pipeline"))
    always_on_h = hour["subtotal"] - pipe_h
    extras = sum(item["cost"] for item in day["lines"]
                 if item["category"] in {"observability", "storage", "security", "orchestration"})
    p = day["params"]
    rebuilt = always_on_h * p["h"] + pipe_h * p["pipeline_h"] + extras
    return {
        "c1_operational_target": c1["operational_target"],
        "c1_limit": c1["limit"],
        "c1_planned_total": planned,
        "c1_envelopes": envelopes,
        "c1_stress": stress,
        "c1_cap_study": cap_study(result, model, prices),
        "control_plane_month_total": month,
        "control_plane_months_in_line": round(model["budget"]["lines"]["bootstrap_control_plane"]["limit"] / month, 2),
        "hour_vs_day": {
            "one_hour_subtotal": hour["subtotal"],
            "pipeline_share_per_hour": round(pipe_h, 4),
            "always_on_per_hour": round(always_on_h, 4),
            "day_hours": p["h"], "day_pipeline_hours": p["pipeline_h"],
            "day_extras_subtotal": round(extras, 4),
            "day_subtotal_rebuilt": round(rebuilt, 4),
            "day_subtotal": day["subtotal"],
            "naive_24x_hour_total": round(24 * hour["total"], 4),
        },
    }


def price_scenario(name: str, scenario: dict, prices: dict, contingency: float) -> dict:
    lines = []
    for line in scenario["lines"]:
        if line["class"] not in CLASSES:
            raise ModelError(f"{name}: unknown cost class {line['class']!r}")
        key = line["price"]
        if key not in prices:
            raise ModelError(f"{name}: unknown price key {key!r}")
        qty = evaluate(line["qty"], scenario["params"])
        if qty < 0:
            raise ModelError(f"{name}: negative quantity in {line['name']!r}")
        unit_price = prices[key]["value"]
        lines.append({
            "name": line["name"],
            "category": line["category"],
            "class": line["class"],
            "price_key": key,
            "price_status": prices[key]["status"],
            "quantity": round(qty, 6),
            "unit": prices[key]["unit"],
            "unit_price": unit_price,
            "cost": round(qty * unit_price, 6),
        })
    subtotal = sum(item["cost"] for item in lines)
    total = subtotal * (1 + contingency)
    by_category: dict[str, float] = {}
    by_class: dict[str, float] = {}
    for item in lines:
        by_category[item["category"]] = by_category.get(item["category"], 0.0) + item["cost"]
        by_class[item["class"]] = by_class.get(item["class"], 0.0) + item["cost"]
    allocation = scenario.get("allocation")
    return {
        "title": scenario["title"],
        "params": scenario["params"],
        "lines": lines,
        "by_category": {k: round(v, 4) for k, v in sorted(by_category.items())},
        "by_class": {k: round(v, 4) for k, v in sorted(by_class.items())},
        "subtotal": round(subtotal, 4),
        "contingency": round(subtotal * contingency, 4),
        "total": round(total, 4),
        "allocation": allocation,
        "within_allocation": None if allocation is None else total <= allocation,
        "margin": None if allocation is None else round(allocation - total, 4),
    }


def apply_overrides(model: dict, overrides: list[str]) -> None:
    for item in overrides:
        try:
            target, value = item.split("=", 1)
            scenario, param = target.split(".", 1)
        except ValueError as exc:
            raise ModelError(f"bad --set {item!r}: use SCENARIO.PARAM=VALUE") from exc
        if scenario not in model["scenarios"]:
            raise ModelError(f"--set: unknown scenario {scenario!r}")
        params = model["scenarios"][scenario]["params"]
        if param not in params:
            raise ModelError(f"--set: unknown parameter {param!r} in {scenario!r}")
        params[param] = evaluate(value, params)


def run(model_path: Path, overrides: list[str]) -> dict:
    model = json.loads(model_path.read_text())
    prices_doc = json.loads((model_path.parent / model["prices_file"]).read_text())
    problems = check_budget(model) + check_derivations(model)
    if problems:
        raise ModelError("; ".join(problems))
    apply_overrides(model, overrides)
    result = {
        "status": model["status"],
        "region": prices_doc["region"],
        "prices_retrieved_on": prices_doc["retrieved_on"],
        "basis": prices_doc["basis"],
        "contingency": model["contingency"],
        "overrides": overrides,
        "scenarios": {
            name: price_scenario(name, sc, prices_doc["prices"], model["contingency"])
            for name, sc in model["scenarios"].items()
        },
        "credits_reporting": model.get("credits_reporting"),
    }
    result["summary"] = summarize(result, model, prices_doc["prices"])
    return result


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--model", type=Path, default=ROOT / "cost" / "cost-model.json")
    parser.add_argument("--json", type=Path, help="write the full result here")
    parser.add_argument("--set", action="append", default=[], dest="overrides")
    args = parser.parse_args(argv)
    try:
        result = run(args.model, args.overrides)
    except (ModelError, KeyError, json.JSONDecodeError) as exc:
        print(f"model error: {exc}", file=sys.stderr)
        return 2
    print(f"Estimate (gross list prices, {result['region']}, retrieved "
          f"{result['prices_retrieved_on']}, contingency {result['contingency']:.0%})")
    over = False
    for name, sc in result["scenarios"].items():
        alloc = "" if sc["allocation"] is None else (
            f"  allocation {sc['allocation']:.2f}  "
            f"{'OK' if sc['within_allocation'] else 'OVER'} (margin {sc['margin']:.2f})")
        print(f"{name:20s} subtotal {sc['subtotal']:9.2f}  total {sc['total']:9.2f}{alloc}")
        over |= sc["within_allocation"] is False
    s = result["summary"]
    print(f"C1 envelopes (target {s['c1_operational_target']:.2f}, limit {s['c1_limit']:.2f}):")
    for name, env in s["c1_envelopes"].items():
        flag = "within target" if env["within_target"] else ("within limit" if env["within_limit"] else "OVER LIMIT")
        print(f"  {name:38s} {env['total']:7.2f}  {flag}")
    for name, st in s["c1_stress"].items():
        flag = "within target" if st["within_target"] else ("within limit" if st["within_limit"] else "OVER LIMIT")
        print(f"  stress {name:31s} {st['total']:7.2f}  {flag}")
    print("C1 cap study (hours from creation; USD with contingency; estimates, not limits):")
    for cap, c in s["c1_cap_study"].items():
        print(f"  cap {cap:>3}h useful {c['useful_window_h']:.2f}h plan-fits {c['planned_window_fits']!s:5} "
              f"stress-fits {c['stress_window_fits']!s:5} costs-cease {c['deadlines_simultaneous_failures']['T5_costs_cease_h']:.2f}h "
              f"forged {c['forged_registry_or_lease_total']:.2f} simultaneous {c['simultaneous_failures_total']:.2f} "
              f"(margin {c['simultaneous_margin_to_limit']:+.2f})")
    print(f"Control plane: {s['control_plane_month_total']:.2f}/month; the USD 3 line covers "
          f"{s['control_plane_months_in_line']:.2f} months")
    if args.json:
        args.json.write_text(json.dumps(result, indent=2) + "\n")
    return 1 if over else 0


if __name__ == "__main__":
    sys.exit(main())
