#!/usr/bin/env python3
"""Every required Terraform test must have run to its end, with the expected result (doc 106 section 8).

`terraform test` answers "Success! 0 passed, 0 failed." and exits 0 when the test file is gone, so its exit code is not enough. The list
of what must run is `required_tests.json`, written by hand on purpose: derived from the test files, it would shrink with them.

    accounted.py FILE.json --mutation NAME     one mutation: all tests ran, and exactly the expected ones failed
    accounted.py --all DIR                     one result for each required execution, no more and no less

check.sh writes the output of `terraform test -json` as `<execution>.json`: `campaign@c1-smoke.tfvars`, `bootstrap`, `mutation@<name>`.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path

REQUIRED = Path(__file__).with_name("required_tests.json")


def read(path: Path) -> tuple[dict[str, str], dict | None, list[str]]:
    """Result of each run, the summary, and what is wrong with the output itself."""
    runs, summary, bad = {}, None, []
    try:
        lines = path.read_text().splitlines()
    except (OSError, UnicodeDecodeError):
        return {}, None, ["no output"]
    for line in lines:
        try:
            d = json.loads(line)
            if not isinstance(d, dict):
                raise ValueError
        except ValueError:
            bad.append("a line of the output is not complete")
            continue
        r = d.get("test_run") or {}
        if r.get("progress") == "complete":
            if r["run"] in runs:
                bad.append(f"ran twice: {r['run']}")
            runs[r["run"]] = r.get("status")
        summary = d.get("test_summary") or summary
    return runs, summary, bad


def problems(path: Path, root: str, fails: list[str], required: dict) -> list[str]:
    runs, summary, out = read(path)
    want = required["roots"][root]
    out += [f"did not run: {n}" for n in want if n not in runs] + [f"not in the required list: {n}" for n in runs if n not in want]
    for n in want:
        expected = "fail" if n in fails else "pass"
        if n in runs and runs[n] != expected:
            out.append(f"{n}: {runs[n]}, expected {expected}")
    if summary is None:
        out.append("the execution did not get to its summary")
    elif (summary.get("passed"), summary.get("failed"), summary.get("errored"), summary.get("skipped")) != (len(want) - len(fails), len(fails), 0, 0):
        out.append("the summary has other numbers")
    return out


def executions(required: dict) -> dict[str, tuple[str, list[str]]]:
    out = {f"{root}@{p}" if p else root: (root, []) for root, profiles in required["executions"].items() for p in profiles}
    return out | {f"mutation@{n}": ("campaign", fails) for n, fails in required["mutations"].items()}


def check_all(folder: Path, required: dict) -> tuple[list[str], int]:
    want, out = executions(required), []
    seen = {p.name.removesuffix(".json") for p in folder.glob("*.json")}
    out += [f"no result: {n}" for n in want if n not in seen] + [f"result that is not in the required list: {n}" for n in sorted(seen - set(want))]
    for name, (root, fails) in want.items():
        if name in seen:
            out += [f"{name}: {p}" for p in problems(folder / f"{name}.json", root, fails, required)]
    return out, sum(len(required["roots"][root]) for root, _ in want.values())


def main(argv: list[str]) -> int:
    required = json.loads(REQUIRED.read_text())
    if len(argv) == 2 and argv[0] == "--all":
        out, total = check_all(Path(argv[1]), required)
        done = f"required Terraform tests: {total} of {total} ran in {len(executions(required))} executions, each with the expected result"
    elif len(argv) == 3 and argv[1] == "--mutation" and argv[2] in required["mutations"]:
        out, done = problems(Path(argv[0]), "campaign", required["mutations"][argv[2]], required), ""
    else:
        out, done = ["usage: see the start of this file; a mutation must be in the required list"], ""
    print("\n".join(f"NOT ACCOUNTED FOR: {x}" for x in out), file=sys.stderr) if out else done and print(done)
    return 1 if out else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
