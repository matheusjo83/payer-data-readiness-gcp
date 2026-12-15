#!/usr/bin/env python3
"""LOCAL HAPI regression (A-11 §5.1): the pinned upstream's HAPI-dependent checks, run once with
the original HAPI image and once with a candidate image, compared check by check.

    tools/bench/hapi_regression.py <upstream checkout at the pinned SHA> --python <venv python> \
        --candidate pdrgcp/hapi-derived:<tag> --out <dir>

Same isolation as `c1_local.py` (compose project `pdrbench`, containers `pdrbench-*`, own volumes,
`down -v` after each run). Upstream's hard-coded `payer-*` docker targets go through
`tools/bench/regression-bin/docker`, which renames them and refuses anything else, so other
stacks' containers on this machine are never touched. The upstream checkout is not modified
(only its git-ignored `data/` is written and removed).

Checks run, in upstream CI order (`.github/workflows/ci.yml`): fhir-publish, reference audit
(initial), fhir-api-check (searches, Bulk $export, CARIN/PDex), fhir-provider-api-check (Provider
Access, Payer-to-Payer, PDex operations), fhir-security-check (SMART), fhir-prior-auth-check (CRD,
DTR, PAS), fhir-failure-check, fhir-validate-all and fhir-reference-profiles (HL7 validator, IGs,
tx.fhir.org), incremental publish with HAPI restart (fhir-publish-check), reference audit
(incremental). A LOCAL comparison: not evidence of behaviour on GCP.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import c1_local as B  # noqa: E402

ORIGINAL = "hapiproject/hapi:v8.12.0-2"
WRAPPER = Path(__file__).resolve().parent / "regression-bin"
STEPS = [
    ("start", [["make", "up"], ["make", "fhir-up"]]),
    ("data", [["make", "seed"], ["make", "pbm"], ["make", "synthea"], ["make", "ingest"], ["make", "dbt"]]),
    ("wait", "wait-api"),
    ("fhir-publish", [["make", "fhir-publish"]]),
    ("reference-audit-initial", [["make", "fhir-reference-audit", "FHIR_AUDIT_DIR=data/fhir_reference_audit/initial"]]),
    ("fhir-api-check", [["make", "fhir-api-check"]]),
    ("fhir-provider-api-check", [["make", "fhir-provider-api-check"]]),
    ("fhir-security-check", [["make", "fhir-security-check"]]),
    ("fhir-prior-auth-check", [["make", "fhir-prior-auth-check"]]),
    ("fhir-failure-check", [["make", "fhir-failure-check"]]),
    ("fhir-validate", [["make", "fhir-validate-all", "fhir-reference-profiles"]]),
    ("incremental-publish-restart", [["make", "dbt"], ["make", "fhir-publish-check"]]),
    ("reference-audit-incremental", [["make", "fhir-reference-audit", "FHIR_AUDIT_DIR=data/fhir_reference_audit/incremental"]]),
]
REPORTS = ["fhir_api.json", "fhir_provider_api.json", "fhir_security.json", "fhir_prior_auth.json",
           "fhir_failure.json", "fhir_publish_check.json"]


def override(out: Path, image: str) -> Path:
    p = B.override_file(out)
    text = p.read_text()
    for svc in ("fhir-server", "fhir-server-provider"):
        text = text.replace(f"  {svc}:\n    container_name: {B.PROJECT}-{svc}\n",
                            f"  {svc}:\n    container_name: {B.PROJECT}-{svc}\n    image: {image}\n")
    p.write_text(text)
    return p


def checks_of(path: Path) -> dict:
    """{(report, group, check): passed} from upstream's Checks reports."""
    out = {}
    try:
        doc = json.loads(path.read_text())
    except (OSError, ValueError):
        return out
    for c in doc.get("checks", []) if isinstance(doc, dict) else []:
        if isinstance(c, dict) and "passed" in c:
            key = f"{path.name}|{c.get('group')}|{c.get('check')}"
            # payer-to-payer match groups get a random id per run: the id is not part of the check
            out[re.sub(r"p2p-match-[0-9a-f]+", "p2p-match-<id>", key)] = bool(c["passed"])
    return out


def run_one(label: str, image: str, up: Path, py: str, out: Path) -> dict:
    d = out / label
    d.mkdir(parents=True, exist_ok=True)
    env = B.env_for(up, override(d, image), py)
    env["PATH"] = f"{WRAPPER}:{env['PATH']}"
    res = {"label": label, "image": image, "steps": {}, "ok": True}
    with open(d / "log.txt", "w") as log:
        for name, cmds in STEPS:
            t0 = time.monotonic()
            try:
                if cmds == "wait-api":
                    B.wait_api(log)
                else:
                    B.run_cmds(cmds, up, env, log, py)
                res["steps"][name] = {"ok": True, "s": round(time.monotonic() - t0, 1)}
            except Exception as exc:  # noqa: BLE001 - a failed check target is a result; continue
                res["steps"][name] = {"ok": False, "s": round(time.monotonic() - t0, 1), "error": str(exc)[:300]}
                res["ok"] = False
                if name in ("start", "data", "wait", "fhir-publish"):
                    break
        checks = {}
        for f in sorted((up / "data").rglob("*.json")):
            if f.name in REPORTS or "fhir_reference_audit" in str(f) or f.name.startswith("fhir_valid"):
                rel = f.relative_to(up / "data")
                (d / "reports" / rel).parent.mkdir(parents=True, exist_ok=True)
                (d / "reports" / rel).write_bytes(f.read_bytes())
                checks.update(checks_of(f))
        res["checks"] = checks
        res["software"] = None
        api = up / "data" / "fhir_api.json"
        if api.exists():
            res["software"] = json.loads(api.read_text()).get("software")
        subprocess.run(["docker", "compose", "--profile", "api", "down", "-v", "--remove-orphans"],
                       cwd=up, env=env, stdout=log, stderr=subprocess.STDOUT)
        subprocess.run(["rm", "-rf", "data"], cwd=up)
    res["residue_after"] = B.residue()
    return res


COUNT_PY = ("import json,urllib.request;print(json.load(urllib.request.urlopen("
            "'http://fhir-server-provider:8080/fhir/Binary?_summary=count',timeout=10)).get('total'))")


def sample_binaries(stop: threading.Event, samples: list) -> None:
    """Read-only: the provider HAPI's Binary count every 3 s, from inside the compose network
    (through the patient gateway container, which is not restarted by the provider check)."""
    t0 = time.monotonic()
    while not stop.is_set():
        r = subprocess.run(["docker", "exec", f"{B.PROJECT}-fhir-gateway-patient", "python", "-c", COUNT_PY],
                           capture_output=True, text=True, timeout=30)
        v = r.stdout.strip()
        samples.append([round(time.monotonic() - t0, 1), int(v) if v.isdigit() else None])
        stop.wait(3)


def run_repeat(label: str, image: str, up: Path, py: str, out: Path, n: int) -> dict:
    """Same preparation as run_one, then the unchanged provider check n times (A-11 complement §1:
    a difference seen once is repeated on both images before it is attributed)."""
    d = out / f"repeat-{label}"
    d.mkdir(parents=True, exist_ok=True)
    env = B.env_for(up, override(d, image), py)
    env["PATH"] = f"{WRAPPER}:{env['PATH']}"
    res = {"label": label, "image": image, "prep": {}, "iterations": []}
    with open(d / "log.txt", "w") as log:
        try:
            for name, cmds in STEPS[:4]:
                t0 = time.monotonic()
                B.wait_api(log) if cmds == "wait-api" else B.run_cmds(cmds, up, env, log, py)
                res["prep"][name] = round(time.monotonic() - t0, 1)
            for i in range(n):
                stop, samples = threading.Event(), []
                th = threading.Thread(target=sample_binaries, args=(stop, samples), daemon=True)
                th.start()
                t0 = time.monotonic()
                try:
                    B.run_cmds([["make", "fhir-provider-api-check"]], up, env, log, py)
                    ok = True
                except Exception:  # noqa: BLE001 - recorded
                    ok = False
                dur = round(time.monotonic() - t0, 1)
                time.sleep(9)
                stop.set()
                th.join(40)
                rep = up / "data" / "fhir_provider_api.json"
                (d / f"fhir_provider_api.{i}.json").write_bytes(rep.read_bytes() if rep.exists() else b"{}")
                ch = checks_of(rep)
                res["iterations"].append({"i": i, "ok": ok, "s": dur, "passed": sum(ch.values()), "total": len(ch),
                                          "failed": sorted(k for k, v in ch.items() if not v),
                                          "binary_samples": samples})
        finally:
            subprocess.run(["docker", "compose", "--profile", "api", "down", "-v", "--remove-orphans"],
                           cwd=up, env=env, stdout=log, stderr=subprocess.STDOUT)
            subprocess.run(["rm", "-rf", "data"], cwd=up)
    res["residue_after"] = B.residue()
    return res


def image_id(image: str) -> str:
    return subprocess.run(["docker", "image", "inspect", "-f", "{{.Id}}", image], capture_output=True,
                          text=True).stdout.strip()


def _security_gate():
    """Preventive security gate (A-24a-R3; doc 45); imported lazily with the repository root on the path."""
    import importlib
    root = str(Path(__file__).resolve().parents[2])
    if root not in sys.path:
        sys.path.insert(0, root)
    return importlib.import_module("tools.security.gate.guard")


def main() -> int:
    _security_gate().refuse("bench-hapi-regression", "HAPI regression blocked: HAPI not authorized")  # A-24a-R3 preventive gate (doc 45)
    ap = argparse.ArgumentParser()
    ap.add_argument("upstream", type=Path)
    ap.add_argument("--python", required=True)
    ap.add_argument("--candidate", required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--repeat-provider", type=int, default=0,
                    help="only: provider check N times per image (after the same preparation). Finding: the "
                         "check is not re-runnable on the same state (consent and match groups persist), so "
                         "only the first iteration of each preparation is comparable")
    ap.add_argument("--fresh-samples", type=int, default=0,
                    help="only: K fresh preparations per image, alternating images, one provider check each")
    a = ap.parse_args()
    up, out = a.upstream.resolve(), a.out.resolve()
    out.mkdir(parents=True, exist_ok=True)
    if B.residue() != {"containers": [], "volumes": []}:
        print("refusing: project pdrbench already has containers or volumes", file=sys.stderr)
        return 2
    others_before = B.others()
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=up, capture_output=True, text=True).stdout.strip()
    if a.fresh_samples:
        runs = []
        for k in range(a.fresh_samples):
            for lbl, img in (("original", ORIGINAL), ("candidate", a.candidate)):
                r = run_repeat(f"{lbl}-{k}", img, up, a.python, out, 1)
                r["image_label"] = lbl
                runs.append(r)
                (out / "hapi-provider-fresh.partial.json").write_text(json.dumps(runs, indent=1) + "\n")
        tally = {lbl: {} for lbl in ("original", "candidate")}
        for r in runs:
            for f in r["iterations"][0]["failed"] if r["iterations"] else ["no iteration"]:
                tally[r["image_label"]][f] = tally[r["image_label"]].get(f, 0) + 1
        rep = {"kind": "fresh-preparation samples of the provider check (not GCP)", "upstream_sha": sha,
               "samples_per_image": a.fresh_samples, "failures_by_check": tally, "runs": runs,
               "images": {"original": image_id(ORIGINAL), "candidate": image_id(a.candidate)},
               "other_containers_unchanged": others_before == B.others()}
        (out / "hapi-provider-fresh.json").write_text(json.dumps(rep, indent=1) + "\n")
        print(json.dumps(tally))
        return 0
    if a.repeat_provider:
        runs = [run_repeat(lbl, img, up, a.python, out, a.repeat_provider)
                for lbl, img in (("original", ORIGINAL), ("candidate", a.candidate))]
        rep = {"kind": "local repetition of the provider check (not GCP)", "upstream_sha": sha, "runs": runs,
               "images": {"original": image_id(ORIGINAL), "candidate": image_id(a.candidate)},
               "other_containers_unchanged": others_before == B.others()}
        (out / "hapi-provider-repeat.json").write_text(json.dumps(rep, indent=1) + "\n")
        print(json.dumps([(r["label"], [(x["passed"], x["total"], x["failed"]) for x in r["iterations"]]) for r in runs]))
        return 0
    runs = [run_one("original", ORIGINAL, up, a.python, out), run_one("candidate", a.candidate, up, a.python, out)]
    o, c = runs[0]["checks"], runs[1]["checks"]
    diff = sorted(k for k in set(o) | set(c) if o.get(k) != c.get(k))
    rep = {"kind": "local regression (not GCP)", "upstream_sha": sha,
           "images": {"original": {"ref": ORIGINAL, "id": image_id(ORIGINAL)},
                      "candidate": {"ref": a.candidate, "id": image_id(a.candidate)}},
           "runs": [{k: v for k, v in r.items() if k != "checks"} | {"checks_total": len(r["checks"]),
                    "checks_passed": sum(r["checks"].values())} for r in runs],
           "check_differences": diff,
           "same_check_set": set(o) == set(c),
           "equivalent": not diff and set(o) == set(c) and all(
               runs[0]["steps"].get(s, {}).get("ok") == runs[1]["steps"].get(s, {}).get("ok") for s, _ in STEPS),
           "other_containers_unchanged": others_before == B.others(),
           "checks_digest": {r["label"]: hashlib.sha256(json.dumps(sorted(r["checks"].items())).encode()).hexdigest()
                             for r in runs}}
    (out / "hapi-regression.json").write_text(json.dumps(rep, indent=1) + "\n")
    print(json.dumps({k: rep[k] for k in ("equivalent", "same_check_set", "other_containers_unchanged")}
                     | {"runs": [(r["label"], r["ok"], r["checks_passed"], r["checks_total"]) for r in rep["runs"]]}))
    return 0 if rep["equivalent"] else 1


if __name__ == "__main__":
    sys.exit(main())
