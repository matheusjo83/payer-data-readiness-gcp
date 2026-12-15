#!/usr/bin/env python3
"""Local C1 benchmark (fourth brief §2.1): the C1 path of the pinned upstream, on this machine,
timed per phase. A LOCAL measurement: not evidence of the duration on GCP (doc 06 §cap study).

    tools/bench/c1_local.py <upstream checkout at the pinned SHA> --python <venv python> \
        --runs 3 --out <dir>

Isolation from anything else on the machine: compose project `pdrbench`, containers renamed
`pdrbench-*`, locally built images tagged `pdrbench/*` (never the upstream's own local tags), its
own volumes; host ports are upstream's (a port in use makes the run fail, never take it over).
Pipeline steps run through `runtime/bin/pdr-step` (0.3-03) with the docker shim's local backend,
which maps upstream's hard-coded `payer-fhir-gateway` to `pdrbench-fhir-gateway` and refuses any
other docker call. Every run ends with `down -v` of that project and removal of the checkout's `data/`; the residue
check lists containers and volumes of the project afterwards.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import statistics
import subprocess
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

PROJECT = "pdrbench"
SERVICES = ["legacy-db", "lakehouse-catalog", "fhir-db", "fhir-server", "fhir-server-provider", "fhir-auth",
            "fhir-gateway-patient", "fhir-gateway", "fhir-gateway-expiry"]
BUILT = {"legacy-db": "pdrbench/legacy-db:16-wal2json", "fhir-auth": "pdrbench/fhir-python:local",
         "fhir-gateway-patient": "pdrbench/fhir-python:local", "fhir-gateway": "pdrbench/fhir-python:local",
         "fhir-gateway-expiry": "pdrbench/fhir-python:local"}
# Phases in the brief's order of concerns; each is a list of commands run in the checkout.
PHASES = [
    ("startup_databases", [["make", "up"]]),
    ("initial_load", [["pdr", "seed"], ["pdr", "pbm"], ["pdr", "synthea"], ["pdr", "ingest"]]),
    ("cdc", [["make", "changes"], ["{PY}", "ingestion/cdc_legacy.py", "sync"]]),
    ("pipelines_dbt", [["pdr", "dbt"]]),
    ("data_validation", [["pdr", "cdc-reconcile"]]),
    ("startup_api", [["make", "fhir-up"]]),
    ("service_availability", "wait-api"),
    ("pipelines_publish", [["pdr", "fhir-publish"]]),
    ("api_validation", [["pdr", "api-check"], ["pdr", "provider-api-check"]]),
    ("evidence", "evidence"),
    ("shutdown", [["docker", "compose", "--profile", "api", "stop"]]),
    ("cleanup", [["docker", "compose", "--profile", "api", "down", "-v", "--remove-orphans"], ["rm", "-rf", "data"]]),
]
ENDPOINTS = ["http://localhost:8090/fhir/metadata", "http://localhost:8092/fhir/metadata",
             "http://localhost:8090/fhir/.well-known/smart-configuration"]
REPO = Path(__file__).resolve().parents[2]
SHIM_MAP = {"payer-fhir-gateway": f"{PROJECT}-fhir-gateway"}  # upstream's hard-coded docker targets


def override_file(out: Path) -> Path:
    lines = ["services:"]
    for s in SERVICES:
        lines.append(f"  {s}:")
        lines.append(f"    container_name: {PROJECT}-{s}")
        if s in BUILT:
            lines.append(f"    image: {BUILT[s]}")
    p = out / "compose.override.pdrbench.yml"
    p.write_text("\n".join(lines) + "\n")
    return p


def env_for(up: Path, override: Path, py: str) -> dict:
    env = dict(os.environ)
    import shutil
    env.update(PDR_REAL_DOCKER=shutil.which("docker"), COMPOSE_PROJECT_NAME=PROJECT, COMPOSE_FILE=f"{up / 'docker-compose.yml'}:{override}", PY=py,
               PATH=f"{Path(py).parent}:{env['PATH']}")  # dbt from the same environment
    return env


def run_cmds(cmds, up: Path, env: dict, log, py: str, results: Path | None = None) -> None:
    for c in cmds:
        if c[0] == "pdr":  # a pipeline step through the workload contract and the docker shim
            step_env = dict(env, PATH=f"{REPO / 'runtime' / 'bin'}:{env['PATH']}", PDR_SHIM_BACKEND="local",
                            PDR_SHIM_MAP=json.dumps(SHIM_MAP), PDR_SHIM_DOCKER=env["PDR_REAL_DOCKER"],
                            PDR_SHIM_PYTHON=sys.executable, PDR_INTENT_ID=f"bench/{c[1]}")
            c = [str(REPO / "runtime" / "bin" / "pdr-step"), "run", c[1], "--upstream", str(up),
                 "--results", str(results), "--python", py]
            log.write(f"\n$ {' '.join(c)}\n")
            log.flush()
            r = subprocess.run(c, cwd=up, env=step_env, stdout=log, stderr=subprocess.STDOUT, timeout=3600)
            if r.returncode != 0:
                raise RuntimeError(f"pdr-step {c[2]} exited {r.returncode}")
            continue
        c = [py if a == "{PY}" else a for a in c]
        if c[0] == "make":
            c = c + [f"PY={py}"]
        log.write(f"\n$ {' '.join(c)}\n")
        log.flush()
        r = subprocess.run(c, cwd=up, env=env, stdout=log, stderr=subprocess.STDOUT, timeout=3600)
        if r.returncode != 0:
            raise RuntimeError(f"{' '.join(c)} exited {r.returncode}")


def wait_api(log, limit_s: int = 900) -> None:
    pending = set(ENDPOINTS)
    end = time.monotonic() + limit_s
    while pending and time.monotonic() < end:
        for u in sorted(pending):
            try:
                with urllib.request.urlopen(u, timeout=5) as r:
                    if r.status == 200:
                        pending.discard(u)
                        log.write(f"ready {u}\n")
            except (urllib.error.URLError, OSError):
                pass
        time.sleep(2)
    if pending:
        raise RuntimeError(f"not available after {limit_s} s: {sorted(pending)}")


def evidence(up: Path, dest: Path) -> dict:
    sums = {}
    for f in sorted((up / "data").glob("*.json")):
        sums[f.name] = hashlib.sha256(f.read_bytes()).hexdigest()
    (dest / "SHA256SUMS").write_text("".join(f"{h}  {n}\n" for n, h in sums.items()))
    for n in ("fhir_api.json", "fhir_provider_api.json", "cdc_reconcile.json", "dbt_run_results.json"):
        if (up / "data" / n).exists():
            (dest / n).write_bytes((up / "data" / n).read_bytes())
    return sums


def residue() -> dict:
    def q(args):
        return subprocess.run(args, capture_output=True, text=True).stdout.split()
    return {"containers": q(["docker", "ps", "-a", "--filter", f"label=com.docker.compose.project={PROJECT}", "--format", "{{.Names}}"]),
            "volumes": q(["docker", "volume", "ls", "--filter", f"label=com.docker.compose.project={PROJECT}", "--format", "{{.Name}}"])}


def others() -> list[str]:
    """Containers of other stacks on this machine (names starting `payer-`): their id, state and
    start time must be identical before and after the benchmark."""
    r = subprocess.run(["docker", "ps", "-a", "--filter", "name=^payer-", "--format", "{{.ID}} {{.Names}}"],
                       capture_output=True, text=True).stdout.split("\n")
    out = []
    for line in filter(None, r):
        cid = line.split()[0]
        st = subprocess.run(["docker", "inspect", "-f", "{{.Name}} {{.State.Status}} {{.State.StartedAt}}", cid],
                            capture_output=True, text=True).stdout.strip()
        out.append(st)
    return sorted(out)


def prepare(up: Path, env: dict, log) -> dict:
    t0 = time.monotonic()
    run_cmds([["docker", "compose", "--profile", "api", "build", "legacy-db", "fhir-auth"],
              ["docker", "compose", "--profile", "api", "pull", "-q", "lakehouse-catalog", "fhir-db", "fhir-server"]],
             up, env, log, env["PY"])
    built = time.monotonic() - t0
    jar = list((up / "tools").glob("synthea-with-dependencies-*.jar"))
    return {"images_s": round(built, 1), "synthea_jar_prestaged": bool(jar)}


def one_run(i: int, up: Path, env: dict, out: Path) -> dict:
    d = out / f"run-{i}"
    d.mkdir(parents=True, exist_ok=True)
    res = {"run": i, "phases": {}, "ok": False}
    with open(d / "log.txt", "w") as log:
        t_all = time.monotonic()
        try:
            for name, cmds in PHASES:
                t0 = time.monotonic()
                if cmds == "wait-api":
                    wait_api(log)
                elif cmds == "evidence":
                    res["evidence_files"] = len(evidence(up, d))
                else:
                    run_cmds(cmds, up, env, log, env["PY"], d / "results")
                res["phases"][name] = round(time.monotonic() - t0, 1)
            res["ok"] = True
        except Exception as exc:  # recorded, then cleaned up below
            res["failed_phase"], res["error"] = name, str(exc)
            res["phases"][name] = round(time.monotonic() - t0, 1)
            subprocess.run(["docker", "compose", "--profile", "api", "down", "-v", "--remove-orphans"],
                           cwd=up, env=env, stdout=log, stderr=subprocess.STDOUT)
            subprocess.run(["rm", "-rf", "data"], cwd=up)
        res["total_s"] = round(time.monotonic() - t_all, 1)
    res["residue_after"] = residue()
    return res


def summarize(runs: list[dict]) -> dict:
    ok = [r for r in runs if r["ok"]]
    out = {}
    for name, _ in PHASES + [("total", None)]:
        vals = [r["total_s"] if name == "total" else r["phases"][name] for r in ok]
        if vals:
            out[name] = {"runs_s": vals, "median_s": round(statistics.median(vals), 1), "max_s": max(vals)}
    return out


def _security_gate():
    """Preventive security gate (A-24a-R3; doc 45); imported lazily with the repository root on the path."""
    import importlib
    root = str(Path(__file__).resolve().parents[2])
    if root not in sys.path:
        sys.path.insert(0, root)
    return importlib.import_module("tools.security.gate.guard")


def main() -> int:
    _security_gate().refuse("bench-c1-local", "C1 local benchmark (compose with HAPI and generator inputs) blocked: C1 not authorized")  # A-24a-R3 preventive gate (doc 45)
    ap = argparse.ArgumentParser()
    ap.add_argument("upstream", type=Path)
    ap.add_argument("--python", required=True)
    ap.add_argument("--runs", type=int, default=3)
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args()
    up, out = a.upstream.resolve(), a.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=up, capture_output=True, text=True).stdout.strip()
    env = env_for(up, override_file(out), a.python)
    if residue() != {"containers": [], "volumes": []}:
        print("refusing: project pdrbench already has containers or volumes", file=sys.stderr)
        return 2
    others_before = others()
    with open(out / "prepare.log", "w") as log:
        prep = prepare(up, env, log)
    runs = []
    for i in range(1, a.runs + 1):
        r = one_run(i, up, env, out)
        runs.append(r)
        print(json.dumps({k: r[k] for k in ("run", "ok", "total_s")}), flush=True)
    others_after = others()
    rep = {
        "kind": "local measurement (not a GCP duration)",
        "other_containers_unchanged": others_before == others_after,
        "upstream_sha": sha,
        "host": {"cpus": os.cpu_count(), "platform": platform.platform(),
                 "mem_gib": round(os.sysconf("SC_PAGE_SIZE") * os.sysconf("SC_PHYS_PAGES") / 2**30, 1)},
        "prepare": prep,
        "runs": runs,
        "summary": summarize(runs),
        "note": "median and maximum only; no percentiles from this few observations",
    }
    (out / "c1-local-benchmark.json").write_text(json.dumps(rep, indent=2) + "\n")
    return 0 if all(r["ok"] for r in runs) else 1


if __name__ == "__main__":
    sys.exit(main())
