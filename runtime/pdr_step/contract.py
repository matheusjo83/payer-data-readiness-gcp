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

OK, FAILED, REFUSED, CONTRACT, DUPLICATE, PAST_CUTOFF = 0, 1, 2, 3, 4, 5
SHIM_REFUSED = 2  # the shim's exit code for a refused docker call
REFUSAL_MARK = "pdr-shim: refused:"

# The C1 path (profiles/c1-smoke.tfvars `steps`) plus the checks C1 runs. Each step is an upstream
# Makefile target run as is; nothing here re-implements upstream logic.
STEPS = {
    "seed": "seed", "pbm": "pbm", "synthea": "synthea", "ingest": "ingest", "dbt": "dbt",
    "cdc-reconcile": "cdc-reconcile", "fhir-clients": "fhir-clients", "fhir-publish": "fhir-publish",
    "api-check": "fhir-api-check", "provider-api-check": "fhir-provider-api-check",
}


# Image roles (A-09 §6.4): data generation (Synthea, Java) is kept out of the runtime image.
STEP_ROLE = {"synthea": "generator"}
ROLES = ("runtime", "generator")


def _now() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _stat_snapshot(data: Path) -> dict[str, tuple]:
    """File identity before a step. Not a wall-clock comparison: file times come from the
    kernel's coarse clock and can read a few milliseconds earlier than time.time(), so a file
    written right after the step started could look older than the step (seen on WSL2 ext4)."""
    snap = {}
    if data.is_dir():
        for f in data.glob("*.json"):
            st = f.stat()
            snap[f.name] = (st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns)
    return snap


def _outputs(data: Path, before: dict[str, tuple]) -> dict[str, str]:
    """Files created or changed (any of inode, size, mtime, ctime) since the snapshot."""
    out = {}
    now = _stat_snapshot(data)
    for name in sorted(now):
        if before.get(name) != now[name]:
            out[name] = hashlib.sha256((data / name).read_bytes()).hexdigest()
    return out


def run_step(step: str, upstream: Path, results: Path, python: str, env: dict | None = None,
             runner=subprocess.run, claims=None) -> int:
    """`claims`: a claim backend (pdr_step.claim); with an intent id, only the execution that
    creates the claim runs the step, every other one exits DUPLICATE without running anything."""
    results.mkdir(parents=True, exist_ok=True)
    e = os.environ if env is None else env
    rec = {"step": step, "started_at": _now(), "intent_id": e.get("PDR_INTENT_ID"), "contract": "pdr-step/1",
           "execution": e.get("CLOUD_RUN_EXECUTION") or e.get("PDR_EXECUTION_ID")}
    if step not in STEPS:
        rec.update(status="refused", exit_code=REFUSED, reason=f"unknown step {step!r}")
        return _write(results, step, rec)
    role = e.get("PDR_IMAGE_ROLE")
    if role:
        need = STEP_ROLE.get(step, "runtime")
        if role not in ROLES or role != need:
            rec.update(status="refused", exit_code=REFUSED,
                       reason=f"step {step!r} runs in the {need} image; this is the {role!r} image")
            return _write(results, step, rec)
    cutoff = e.get("PDR_STOP_NEW_AFTER")
    if cutoff:
        # T1 of the campaign cap (doc 06): no new step starts after it, whether or not the campaign
        # still holds its lease (fifth brief §4: the cap stops new activity even with an active lease).
        # A malformed value refuses too: a cut-off that cannot be read must not be ignored.
        try:
            at = dt.datetime.fromisoformat(cutoff.replace("Z", "+00:00"))
            past = at.tzinfo is None or dt.datetime.now(dt.UTC) >= at
        except ValueError:
            past = True
        if past:
            rec.update(status="past-cutoff", exit_code=PAST_CUTOFF, cutoff=cutoff,
                       reason="campaign stop-new-activities deadline (T1) reached or unreadable: step not started")
            return _write(results, step, rec)
    if not (upstream / "Makefile").is_file():
        rec.update(status="contract-error", exit_code=CONTRACT, reason="upstream checkout not found")
        return _write(results, step, rec)
    if claims is not None and rec["intent_id"]:
        from .claim import DUPLICATE as DUP
        state, held = claims.claim(rec["intent_id"], {"intent_id": rec["intent_id"], "step": step, "status": "running",
                                                       "execution": rec["execution"], "claimed_at": rec["started_at"]})
        if state == DUP:
            st = held.get("status")
            rec.update(status="duplicate", exit_code=DUPLICATE, claim=held,
                       reason=("already completed by another execution" if st in ("succeeded", "failed", "refused")
                               else "claimed by another execution, running or interrupted: needs_reconciliation"))
            return _write(results, f"{step}.duplicate-{rec['execution'] or 'local'}", rec, step)
        rec["claim"] = "claimed"
    try:
        sha = runner(["git", "rev-parse", "HEAD"], cwd=upstream, capture_output=True, text=True)
        rec["upstream_sha"] = sha.stdout.strip() if sha.returncode == 0 else None
    except FileNotFoundError:
        rec["upstream_sha"] = None  # no git in the images (found running the image, A-09)
    if rec["upstream_sha"] is None and (upstream / ".upstream-sha").is_file():
        # images carry a `git archive` export without .git: the SHA is written at build time
        rec["upstream_sha"] = (upstream / ".upstream-sha").read_text().strip()
    before = _stat_snapshot(upstream / "data")
    t0 = time.monotonic()
    log = results / f"{step}.log"
    with open(log, "w") as fh:
        r = runner(["make", STEPS[step], f"PY={python}"], cwd=upstream, env=env, stdout=fh, stderr=subprocess.STDOUT)
    text = log.read_text(errors="replace")
    rec["duration_s"] = round(time.monotonic() - t0, 2)
    rec["finished_at"] = _now()
    rec["log_sha256"] = hashlib.sha256(text.encode()).hexdigest()
    rec["outputs"] = _outputs(upstream / "data", before)
    if REFUSAL_MARK in text:
        # a refused docker call inside the step: refused, even if upstream ignored the exit code
        rec.update(status="refused", exit_code=REFUSED,
                   reason=next(line for line in text.splitlines() if REFUSAL_MARK in line))
    elif r.returncode == 0:
        rec.update(status="succeeded", exit_code=OK)
    else:
        rec.update(status="failed", exit_code=FAILED, upstream_exit_code=r.returncode)
    if rec.get("claim") == "claimed":
        claims.finish(rec["intent_id"], {"intent_id": rec["intent_id"], "step": step, "status": rec["status"],
                                         "execution": rec["execution"], "finished_at": rec["finished_at"]})
    return _write(results, step, rec)


def _write(results: Path, name: str, rec: dict, step: str | None = None) -> int:
    # `name` differs from the step for a duplicate, so the winner's result file is never replaced
    tmp = results / f".{name}.json.tmp"
    tmp.write_text(json.dumps(rec, indent=2, sort_keys=True) + "\n")
    tmp.replace(results / f"{name}.json")  # a reader never sees a partial result file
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
    claims = None
    if os.environ.get("PDR_CLAIMS_DIR"):
        from .claim import FileClaims
        claims = FileClaims(Path(os.environ["PDR_CLAIMS_DIR"]))
    return run_step(a.step, a.upstream.resolve(), a.results.resolve(), a.python, env=dict(os.environ), claims=claims)


if __name__ == "__main__":
    sys.exit(main())
