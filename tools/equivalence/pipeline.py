"""0.5-02 local pipeline campaign: PostgreSQL/CDC (block B) and lakehouse/dbt (block C); doc 42.

    python3 tools/equivalence/pipeline.py --run-id eqm1 --work DIR [--root DIR]

Both sides run the SAME upstream steps, in the same order, with the same seeds and parameters,
each against its OWN pair of local databases on its OWN internal Docker network (no egress):

- reference: upstream v3.10.0 (a `git archive` export of the read-only clone) in the reference
  image (python:3.12-slim digest of upstream.lock + upstream requirements, Python 3.12.16);
- candidate: the GCP pipeline runtime image (pdrgcp/pipeline:0.3.0-local, its own upstream copy).

Databases on each side: legacy Postgres 16.16 + wal2json 2.7 (`pdrgcp/legacy-db:0.3.0-local`, built
from upstream legacy_db/Dockerfile at 659ffa0; class upstream_reference, local reproduction only)
and the DuckLake catalog (postgres:16 at the digest of upstream.lock). On GCP the legacy database is
Cloud SQL: this local Postgres represents the SOURCE only and proves nothing about Cloud SQL.

Steps (upstream scripts and Makefile commands, unchanged): seed (generator, seed 42, default
volumes and as-of) -> PBM feed -> CDC snapshot -> PBM load -> dbt build excluding the models that
need FHIR (Synthea) or terminology (external downloads) -> change batch (simulate_changes.py,
300 events, --seed 42, --as-of 2026-09-28, no pauses) -> CDC sync -> incremental dbt build of the
current-state models and assert_cdc_current_state_matches_full (as `make cdc-check`) -> cdc_reconcile
-> a second CDC sync with no changes (replay / idempotence) -> change_batch_test.py. The neutral
extractor (tools/equivalence/extract.py) exports legacy and lakehouse tables after the seed, after
the initial load, after the sync and after the replay, inside each side's container.

Resources are named `pdrm-<run>-...` and labelled `pdr.equivalence.run=<run>`; cleanup removes only
those (containers with their anonymous volumes, networks), in success, failure or interruption.
Inventories of containers, networks and volumes are taken before and after.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.equivalence import execute as X  # noqa: E402
from tools.equivalence import provenance as P  # noqa: E402
from tools.equivalence import reference_env as RE  # noqa: E402

CANDIDATE_IMAGE = "pdrgcp/pipeline:0.3.0-local"
LEGACY_IMAGE = "pdrgcp/legacy-db:0.3.0-local"
CATALOG_IMAGE = "postgres:16@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a"
LEGACY_CMD = ["postgres", "-c", "wal_level=logical", "-c", "max_replication_slots=4", "-c",
              "output_plugin_libraries=pgoutput,test_decoding,wal2json", "-c", "max_slot_wal_keep_size=1GB"]  # docker-compose.yml
HOMES = {"reference": "/home/ref", "candidate": "/home/pdr"}
DBT_EXCLUDE = "source:fhir+ source:terminology+"
CHANGES = ["--events", "300", "--duration", "0", "--seed", "42", "--as-of", "2026-09-28"]
EXTRACT = "/opt/eqtools/extract.py"


def dbt_cmd(args: str, out: str) -> list[str]:
    return ["sh", "-c", f"cd dbt && dbt build --profiles-dir . {args}; rc=$?; cp target/run_results.json ../data/{out} 2>/dev/null; exit $rc"]


STEPS = [
    ("seed", ["python", "legacy_db/seed/generate_legacy_data.py"]),
    ("pbm", ["python", "scripts/generate_pbm_feed.py"]),
    ("extract_seed", ["python", EXTRACT, "data/extract/seed", "--legacy"]),
    ("cdc_snapshot", ["python", "ingestion/cdc_legacy.py", "sync"]),
    ("load_pbm", ["python", "ingestion/load_pbm.py"]),
    ("dbt_full", dbt_cmd(f"--exclude {DBT_EXCLUDE}", "dbt_run_results_full.json")),
    ("extract_initial", ["python", EXTRACT, "data/extract/initial", "--legacy", "--lakehouse"]),
    ("changes", ["python", "legacy_db/seed/simulate_changes.py", *CHANGES]),
    ("cdc_sync", ["python", "ingestion/cdc_legacy.py", "sync"]),
    ("dbt_incremental", dbt_cmd("-s path:models/staging/legacy/current assert_cdc_current_state_matches_full", "dbt_run_results_incr.json")),
    ("reconcile", ["python", "scripts/cdc_reconcile.py"]),
    ("extract_synced", ["python", EXTRACT, "data/extract/synced", "--legacy", "--lakehouse"]),
    ("replay", ["python", "ingestion/cdc_legacy.py", "sync"]),
    ("extract_replayed", ["python", EXTRACT, "data/extract/replayed", "--lakehouse"]),
    ("change_batch_test", ["python", "scripts/change_batch_test.py"]),
]
SECRET_ENV = ("password=",)


def _now() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


class Campaign:
    def __init__(self, run_id: str, work: Path, root: Path, cli=subprocess.run, gate=None):
        if not X.NAME.match(run_id):
            raise X.Refused("run id must be a plain lower-case name")
        self.run_id, self.work, self.root, self.cli = run_id, work, root, cli
        self.label = f"pdr.equivalence.run={run_id}"
        self.created = {"containers": [], "networks": []}
        self.steps: list[dict] = []
        # Preventive security gate (A-24a-R3; doc 45): every container start goes through SG5 and runs the
        # approved image ID with --pull=never. `gate` is injectable for tests only; there is no switch.
        self.gate = gate or X.default_gate

    def name(self, *parts: str) -> str:
        n = "-".join(["pdrm", self.run_id, *parts])
        if not X.NAME.match(n):
            raise X.Refused(f"resource name not allowed: {n}")
        return n

    def docker(self, *args, timeout=900, check=False) -> subprocess.CompletedProcess:
        r = self.cli(["docker", *args], capture_output=True, text=True, timeout=timeout)
        if check and r.returncode != 0:
            raise RuntimeError(f"docker {args[0]} failed: {(r.stderr or '').strip()[-300:]}")
        return r

    # inventory ---------------------------------------------------------------------------------
    def inventory(self) -> dict:
        def ls(*a):
            return sorted(x for x in (self.docker(*a).stdout or "").split() if x)
        return {"containers": ls("ps", "-a", "--format", "{{.Names}}"), "networks": ls("network", "ls", "--format", "{{.Name}}"),
                "volumes": ls("volume", "ls", "--format", "{{.Name}}")}

    # databases ---------------------------------------------------------------------------------
    def start_side(self, side: str, init_dir: Path) -> dict:
        for img in (LEGACY_IMAGE, CATALOG_IMAGE):
            if any(b in img for b in X.BLOCKED_IMAGES):
                raise X.Refused(img)
        net = self.name(side)
        self.docker("network", "create", "--internal", "--label", self.label, net, check=True)
        self.created["networks"].append(net)
        legacy, catalog = self.name(side, "legacy"), self.name(side, "catalog")
        self.created["containers"] += [legacy, catalog]
        legacy_id, catalog_id = self.gate(LEGACY_IMAGE, "equivalence-legacy-db"), self.gate(CATALOG_IMAGE, "equivalence-catalog-db")
        self.docker("run", "--pull=never", *X.PF(legacy_id), "-d", "--name", legacy, "--label", self.label, "--network", net,
                    "-e", "POSTGRES_DB=payer_legacy", "-e", "POSTGRES_USER=legacy", "-e", "POSTGRES_PASSWORD=legacy",
                    "-v", f"{init_dir}:/docker-entrypoint-initdb.d:ro", legacy_id, *LEGACY_CMD, check=True)
        self.docker("run", "--pull=never", *X.PF(catalog_id), "-d", "--name", catalog, "--label", self.label, "--network", net,
                    "-e", "POSTGRES_DB=lakehouse", "-e", "POSTGRES_USER=lakehouse", "-e", "POSTGRES_PASSWORD=lakehouse",
                    catalog_id, check=True)
        for c, user, db in ((legacy, "legacy", "payer_legacy"), (catalog, "lakehouse", "lakehouse")):
            for _ in range(120):
                if self.docker("exec", c, "pg_isready", "-h", "127.0.0.1", "-U", user, "-d", db).returncode == 0:
                    break
                time.sleep(1)
            else:
                raise RuntimeError(f"{c} not ready")
        return {"network": net, "legacy": legacy, "catalog": catalog}

    def env(self, side: str) -> dict:
        return {"LEGACY_PG_DSN": f"host={self.name(side, 'legacy')} port=5432 dbname=payer_legacy user=legacy password=legacy",
                "LAKEHOUSE_CATALOG": f"host={self.name(side, 'catalog')} port=5432 dbname=lakehouse user=lakehouse password=lakehouse",
                "PYTHONHASHSEED": "0", "DO_NOT_TRACK": "1", "DBT_SEND_ANONYMOUS_USAGE_STATS": "false", "TZ": "UTC"}

    def step(self, side: str, image: str, mounts: list[str], name: str, argv: list[str], logs: Path, timeout=1800) -> dict:
        if any(b in image for b in X.BLOCKED_IMAGES):
            raise X.Refused(f"image {image!r} is blocked")
        image_id = self.gate(image, f"equivalence-{side}-{name}")
        cname = self.name(side, name.replace("_", "-"))
        self.created["containers"].append(cname)
        env = []
        for k, v in self.env(side).items():
            env += ["-e", f"{k}={v}"]
        cmd = ["run", "--pull=never", *X.PF(image_id), "--rm", "--name", cname, "--label", self.label, "--network", self.name(side), "--cap-drop", "ALL",
               "--security-opt", "no-new-privileges", *env, *mounts, "-w", "/opt/upstream", "--entrypoint", argv[0], image_id, *argv[1:]]
        t0 = time.monotonic()
        try:
            r = self.docker(*cmd, timeout=timeout)
            kind, rc, out = "completed", r.returncode, (r.stdout or "") + (r.stderr or "")
        except subprocess.TimeoutExpired:
            self.docker("rm", "-f", cname)
            kind, rc, out = "infrastructure", None, "timeout"
        secs = round(time.monotonic() - t0, 2)
        (logs / f"{side}.{name}.log").write_text(out)
        rec = {"side": side, "step": name, "kind": kind, "exit": rc, "seconds": secs,
               "log_sha256": hashlib.sha256(out.encode()).hexdigest(), "log_tail": [ln for ln in out.splitlines()[-6:]
                                                                                 if not any(s in ln for s in SECRET_ENV)]}
        self.steps.append(rec)
        return rec

    def release_files(self, image: str, host_dir: Path, side: str) -> int:
        """Files written by the image's non-root user: make them removable by the owner of the work directory."""
        if any(b in image for b in X.BLOCKED_IMAGES):
            raise X.Refused(f"image {image!r} is blocked")
        image_id = self.gate(image, f"equivalence-{side}-release")
        n = self.name(side, "release")
        self.created["containers"].append(n)
        return self.docker("run", "--pull=never", *X.PF(image_id), "--rm", "--name", n, "--label", self.label, "--network", "none", "-v", f"{host_dir}:/d",
                           "--entrypoint", "chmod", image_id, "-R", "a+rwX", "/d").returncode

    def cleanup(self) -> dict:
        """Only this run's resources: by label, then by the names it created."""
        removed = {"containers": [], "networks": []}
        names = set(self.created["containers"])
        names |= set((self.docker("ps", "-a", "--filter", f"label={self.label}", "--format", "{{.Names}}").stdout or "").split())
        for n in sorted(names):
            if n.startswith(f"pdrm-{self.run_id}-") and self.docker("rm", "-f", "-v", n).returncode == 0:
                removed["containers"].append(n)
        nets = set(self.created["networks"]) | set((self.docker("network", "ls", "--filter", f"label={self.label}",
                                                                "--format", "{{.Name}}").stdout or "").split())
        for n in sorted(nets):
            if n.startswith(f"pdrm-{self.run_id}") and self.docker("network", "rm", n).returncode == 0:
                removed["networks"].append(n)
        left_c = (self.docker("ps", "-a", "--filter", f"label={self.label}", "--format", "{{.Names}}").stdout or "").split()
        left_n = (self.docker("network", "ls", "--filter", f"label={self.label}", "--format", "{{.Name}}").stdout or "").split()
        return {"removed": removed, "left": {"containers": left_c, "networks": left_n}}


def prepare_reference_tree(c: Campaign, copy: Path) -> Path:
    ref = X.export_checkout(copy, c.work, P.pinned()["commit"])
    for p in [ref, *ref.rglob("*")]:
        if not p.is_symlink():
            os.chmod(p, 0o777 if p.is_dir() else 0o666)
    return ref


def run_campaign(run_id: str, work: Path, root: Path, sides=("reference", "candidate"), cli=subprocess.run) -> dict:
    copy = root / f"upstream-{P.pinned()['version']}"
    env_check = {"upstream": RE.verify_upstream(copy), "image": RE.verify_image(), "extensions": RE.verify_extensions(root)}
    work = work / run_id
    work.mkdir(parents=True, exist_ok=False)
    logs = work / "logs"
    logs.mkdir()
    c = Campaign(run_id, work, root, cli)
    before = c.inventory()
    started = _now()
    stopped = {"signal": None}

    def on_signal(signum, _frame):
        stopped["signal"] = signum
        raise KeyboardInterrupt

    old = signal.signal(signal.SIGTERM, on_signal)
    result = {"run_id": run_id, "started_at": started, "environment": env_check, "sides": {}}
    ext = root / "duckdb-extensions"
    tools = Path(__file__).resolve().parent
    layout: dict = {}
    try:
        ref_tree = prepare_reference_tree(c, copy)
        init_dir = ref_tree / "legacy_db" / "init"
        cand_data = X.owned_dir(work, "candidate")
        layout = {
            "reference": (RE.IMAGE, ["-v", f"{ref_tree}:/opt/upstream", "-v", f"{ext}:{HOMES['reference']}/.duckdb/extensions:ro",
                                     "-v", f"{tools}/extract.py:{EXTRACT}:ro"], ref_tree / "data"),
            "candidate": (CANDIDATE_IMAGE, ["-v", f"{cand_data}:/opt/upstream/data", "-v", f"{ext}:{HOMES['candidate']}/.duckdb/extensions:ro",
                                            "-v", f"{tools}/extract.py:{EXTRACT}:ro"], cand_data),
        }
        (ref_tree / "data").mkdir(exist_ok=True)
        os.chmod(ref_tree / "data", 0o777)
        for side in sides:
            image, mounts, data = layout[side]
            dbs = c.start_side(side, init_dir)
            side_rec = {"image": image, "image_id": c.docker("image", "inspect", image, "--format", "{{.Id}}").stdout.strip(),
                        "databases": {"legacy_image_id": c.docker("image", "inspect", LEGACY_IMAGE, "--format", "{{.Id}}").stdout.strip(),
                                      "catalog_image": CATALOG_IMAGE}, "network": dbs["network"], "steps": []}
            for name, argv in STEPS:
                rec = c.step(side, image, mounts, name, argv, logs)
                side_rec["steps"].append(rec)
                print(f"{side} {name}: {rec['kind']} exit={rec['exit']} {rec['seconds']}s", flush=True)
            side_rec["data"] = str(data)
            result["sides"][side] = side_rec
    except KeyboardInterrupt:
        result["interrupted"] = {"signal": stopped["signal"]}
    finally:
        for side, (image, _m, data) in layout.items():
            if Path(data).exists():
                c.release_files(image, Path(data).parent if side == "reference" else Path(data), side)
        result["cleanup"] = c.cleanup()
        signal.signal(signal.SIGTERM, old)
    after = c.inventory()
    result["finished_at"] = _now()
    result["inventory"] = {"before": {k: len(v) for k, v in before.items()}, "after": {k: len(v) for k, v in after.items()},
                           "added": {k: sorted(set(after[k]) - set(before[k])) for k in after},
                           "removed": {k: sorted(set(before[k]) - set(after[k])) for k in after}}
    result["steps"] = c.steps
    (work / "campaign.json").write_text(json.dumps(result, indent=1, sort_keys=True))
    return result


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-id", required=True)
    ap.add_argument("--work", type=Path, required=True)
    ap.add_argument("--root", type=Path, default=None)
    a = ap.parse_args(argv)
    res = run_campaign(a.run_id, a.work.resolve(), (a.root or RE.default_root()).resolve())
    print(json.dumps({"cleanup": res["cleanup"], "inventory_added": res["inventory"]["added"],
                      "interrupted": res.get("interrupted")}, indent=1))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
