"""`pdr-step`: run one upstream step and write its result file (see package docstring)."""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import subprocess
import sys
import time
from pathlib import Path

OK, FAILED, REFUSED, CONTRACT = 0, 1, 2, 3
SHIM_REFUSED = 2  # the shim's exit code for a refused docker call
REFUSAL_MARK = "pdr-shim: refused:"

# The C1 path (profiles/c1-smoke.tfvars `steps`) plus the checks C1 runs. Each step is an upstream
# Makefile target run as is; nothing here re-implements upstream logic.
STEPS = {
    "seed": "seed", "pbm": "pbm", "synthea": "synthea", "ingest": "ingest", "dbt": "dbt",
    "cdc-reconcile": "cdc-reconcile", "fhir-clients": "fhir-clients", "fhir-publish": "fhir-publish",
    "api-check": "fhir-api-check", "provider-api-check": "fhir-provider-api-check",
}


def _now() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _outputs(data: Path, since: float) -> dict[str, str]:
    out = {}
    if data.is_dir():
        for f in sorted(data.glob("*.json")):
            if f.stat().st_mtime >= since:
                out[f.name] = hashlib.sha256(f.read_bytes()).hexdigest()
    return out


def run_step(step: str, upstream: Path, results: Path, python: str, env: dict | None = None,
             runner=subprocess.run) -> int:
    results.mkdir(parents=True, exist_ok=True)
    rec = {"step": step, "started_at": _now(), "intent_id": (os.environ if env is None else env).get("PDR_INTENT_ID"),
           "contract": "pdr-step/1"}
    if step not in STEPS:
        rec.update(status="refused", exit_code=REFUSED, reason=f"unknown step {step!r}")
        return _write(results, step, rec)
    if not (upstream / "Makefile").is_file():
        rec.update(status="contract-error", exit_code=CONTRACT, reason="upstream checkout not found")
        return _write(results, step, rec)
    sha = runner(["git", "rev-parse", "HEAD"], cwd=upstream, capture_output=True, text=True)
    rec["upstream_sha"] = sha.stdout.strip() if sha.returncode == 0 else None
    t0, wall0 = time.monotonic(), time.time()
    log = results / f"{step}.log"
    with open(log, "w") as fh:
        r = runner(["make", STEPS[step], f"PY={python}"], cwd=upstream, env=env, stdout=fh, stderr=subprocess.STDOUT)
    text = log.read_text(errors="replace")
    rec["duration_s"] = round(time.monotonic() - t0, 2)
    rec["finished_at"] = _now()
    rec["log_sha256"] = hashlib.sha256(text.encode()).hexdigest()
    rec["outputs"] = _outputs(upstream / "data", wall0)
    if REFUSAL_MARK in text:
        # a refused docker call inside the step: refused, even if upstream ignored the exit code
        rec.update(status="refused", exit_code=REFUSED,
                   reason=next(line for line in text.splitlines() if REFUSAL_MARK in line))
    elif r.returncode == 0:
        rec.update(status="succeeded", exit_code=OK)
    else:
        rec.update(status="failed", exit_code=FAILED, upstream_exit_code=r.returncode)
    return _write(results, step, rec)


def _write(results: Path, step: str, rec: dict) -> int:
    tmp = results / f".{step}.json.tmp"
    tmp.write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n")
    tmp.replace(results / f"{step}.json")  # a reader never sees a partial result file
    return rec["exit_code"]


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="pdr-step")
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("step")
    r.add_argument("--upstream", type=Path, default=Path(os.environ.get("PDR_UPSTREAM", "/opt/upstream")))
    r.add_argument("--results", type=Path, default=Path(os.environ.get("PDR_RESULTS", "results")))
    r.add_argument("--python", default=os.environ.get("PDR_PYTHON", sys.executable))
    sub.add_parser("steps")
    a = ap.parse_args(argv)
    if a.cmd == "steps":
        print("\n".join(sorted(STEPS)))
        return OK
    return run_step(a.step, a.upstream.resolve(), a.results.resolve(), a.python, env=dict(os.environ))


if __name__ == "__main__":
    sys.exit(main())
