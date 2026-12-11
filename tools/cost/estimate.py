#!/usr/bin/env python3
"""Price the scenarios in cost/cost-model.json with cost/prices.<region>.json.

Standard library only. Offline. Quantities are arithmetic expressions over the
scenario's parameters; anything else is rejected. Exit code 1 if a scenario with
an allocation exceeds it after contingency, 2 on a model error.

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


def price_scenario(name: str, scenario: dict, prices: dict, contingency: float) -> dict:
    lines = []
    for line in scenario["lines"]:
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
    allocation = scenario.get("allocation")
    return {
        "title": scenario["title"],
        "params": scenario["params"],
        "lines": lines,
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
    apply_overrides(model, overrides)
    return {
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
    }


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
    if args.json:
        args.json.write_text(json.dumps(result, indent=2) + "\n")
    return 1 if over else 0


if __name__ == "__main__":
    sys.exit(main())
