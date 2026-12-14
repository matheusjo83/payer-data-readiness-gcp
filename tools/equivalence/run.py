"""Equivalence harness runner (0.5-01; doc 41).

    python3 tools/equivalence/run.py --reference-copy DIR --reference-python PY \
        --candidate-image IMAGE --sof-suite DIR --work DIR --out docs/evidence/equivalence-0.5-01

Runs every measured case on the reference (the pinned upstream export, reference interpreter)
and on the candidate (the GCP pipeline runtime image, local container, no network, no
credentials), compares with the declared comparator and normalization, and writes the run record
`pdr.equivalence/1.0`, a `pdr.cec/1.0` document and the kit report, all through EEF-20
`persist()` and `tools/security/safe_publish.py` (all verified files or nothing).

Cases without a runnable pair (blocked, not executed, not applicable) come from
tools/equivalence/inventory.json, so the verdict keeps them. Nothing here calls a cloud API.
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.equivalence import compare as C  # noqa: E402
from tools.equivalence import contract as K  # noqa: E402
from tools.equivalence import execute as X  # noqa: E402
from tools.equivalence import normalize as N  # noqa: E402
from tools.equivalence import provenance as P  # noqa: E402
from tools.equivalence import states as S  # noqa: E402

VERSION = "0.1.0"
INVENTORY = Path(__file__).with_name("inventory.json")
LOG_RULES = ["tmp-paths", "workdir-paths", "unittest-timing", "trailing-whitespace"]
PINNED_PACKAGES = ("duckdb", "dbt-core", "dbt-duckdb", "psycopg", "splink", "pyarrow", "PyJWT", "cryptography")

# Measured cases: the same argv on both sides; `reports` are data/ files compared semantically.
MEASURED = [
    {"id": "C-REF-INTEGRITY", "inv": "INV-18", "dimension": "C", "title": "FHIR reference integrity fixtures and publication gate",
     "argv": ["fhir/test_reference_integrity.py", "-v"], "reports": ["fhir_reference_integrity_patient-access.json",
                                                               "fhir_reference_integrity_provider-access.json"]},
    {"id": "C-REF-AUDIT", "inv": "INV-18", "dimension": "C", "title": "FHIR reference audit tests", "argv": ["fhir/test_reference_audit.py", "-v"]},
    {"id": "C-REF-REGRESSION", "inv": "INV-18", "dimension": "C", "title": "FHIR reference regression tests",
     "argv": ["fhir/test_reference_regression.py", "-v"]},
    {"id": "C-REF-HISTORY", "inv": "INV-18", "dimension": "C", "title": "FHIR reference history tests", "argv": ["scripts/test_reference_history.py", "-v"]},
    {"id": "C-FHIR-SCALE-TEST", "inv": "INV-25", "dimension": "C", "title": "FHIR scale tooling unit tests", "argv": ["scripts/test_fhir_scale.py", "-v"]},
    {"id": "C-EVIDENCE-SELFTEST", "inv": "INV-23", "dimension": "C", "title": "evidence package self-test", "argv": ["scripts/evidence.py", "selftest"]},
    {"id": "C-VALIDATE-SELFTEST", "inv": "INV-17", "dimension": "C", "title": "validator code-system classification self-test",
     "argv": ["fhir/validate.py", "selftest"]},
    {"id": "C-NAMES-SELFTEST", "inv": "INV-24", "dimension": "C", "title": "public-names scenario self-test", "argv": ["scripts/public_names.py", "selftest"]},
    {"id": "D-QARCHIVE-SELFTEST", "inv": "INV-22", "dimension": "D", "title": "quality-history archive self-test (append-only, idempotent writers)",
     "argv": ["scripts/quality_archive.py", "selftest"], "requires": ["git"]},
    {"id": "C-SOF-CONFORMANCE", "inv": "INV-08", "dimension": "C", "title": "SQL on FHIR v2 official suite against the DuckDB compiler",
     "argv": ["fhir/conformance.py"], "reports": ["sof_conformance.json"], "stage_suite": True, "log": "text"},
]


def _now() -> str:
    return dt.datetime.now(dt.UTC).isoformat(timespec="seconds").replace("+00:00", "Z")


def _case(base: dict, **kw) -> dict:
    c = {"id": base["id"], "title": base["title"], "dimension": base["dimension"], "inventory": base.get("inv")}
    c.update(kw)
    return c


def judge(ref: dict, cand: dict, compare_fn, base: dict, comparator: str, criterion: str, normalization: list[str]) -> dict:
    """Turn two executions into a state. Infrastructure failures and unreadable artifacts are
    INCONCLUSIVE; only a completed, readable comparison can be EQUIVALENT or DIVERGENT."""
    common = {"comparator": comparator, "criterion": criterion, "normalization": normalization, "evidence": "measured"}
    for side, r in (("reference", ref), ("candidate", cand)):
        if r.get("kind") != "completed":
            return _case(base, state=S.INCONCLUSIVE, reason=f"{side} execution failed (infrastructure: {r.get('error')})", **common)
    try:
        res = compare_fn()
    except (C.Unreadable, C.Unparseable, P.IntegrityError, FileNotFoundError) as e:
        return _case(base, state=S.INCONCLUSIVE, reason=f"comparison could not decide: {e}", **common)
    return _case(base, state=S.EQUIVALENT if res["equal"] else S.DIVERGENT, result=res, **common)


def measured_case(spec: dict, a: argparse.Namespace, docker: X.Docker, work: Path, ref_export: Path) -> dict:
    text_mode = spec.get("log") == "text"
    criterion = ("identical exit code and normalized log text" if text_mode else
                 "identical exit code, outcome lines and unittest summary after the declared log rules") + (
        "; identical data reports (canonical JSON)" if spec.get("reports") else "")
    comparator = ("normalized_text" if text_mode else "logs_outcomes") + (" + json_semantic(reports)" if spec.get("reports") else "")
    for tool in spec.get("requires", []):
        code = f"import shutil,sys; sys.exit(0 if shutil.which({tool!r}) else 3)"
        missing = []
        if docker.exec_python(a.candidate_image, f"{spec['id'].lower()}-pre", code, [])["exit"] != 0:
            missing.append("candidate (runtime image, by design)")
        if reference_python_out(a, docker, code, f"{spec['id'].lower()}-pre-ref")[0] != 0:
            missing.append("reference")
        if missing:
            # a tool missing on either side makes the check fail for an environmental reason: identical failures on
            # both sides would otherwise compare as equal (a false equivalence)
            return _case(spec, state=S.INCONCLUSIVE, comparator=comparator, criterion=criterion, normalization=LOG_RULES, evidence="measured",
                         reason=f"precondition not met: `{tool}` is not available in the {' and '.join(missing)} environment; "
                                "not run, so no comparison and no divergence")
    ref_dir = Path(tempfile.mkdtemp(prefix=f"refrun-{spec['id'].lower()}-", dir=work))
    shutil.copytree(ref_export, ref_dir / "u")
    ref_cwd = ref_dir / "u"
    suite = a.sof_suite if spec.get("stage_suite") else None
    if suite:
        X.copy_plain(suite, ref_cwd / "data" / "sof_tests")
    ref = reference_exec(a, docker, ref_cwd, spec["argv"], spec["id"].lower())
    cand_data = X.owned_dir(work, spec["id"].lower(), seed_from=suite)
    if suite:
        (cand_data / suite.name).rename(cand_data / "sof_tests")
    cand = docker.run(a.candidate_image, spec["id"].lower(), spec["argv"], cand_data, a.timeout)
    prefixes = [str(ref_cwd), "/opt/upstream"]

    def cmp():
        rt, _ = N.text(ref.get("stdout", "") + ref.get("stderr", ""), LOG_RULES, prefixes)
        ct, _ = N.text(cand.get("stdout", "") + cand.get("stderr", ""), LOG_RULES, prefixes)
        out = (C.normalized_text if text_mode else C.logs_outcomes)(rt, ct, ref["exit"], cand["exit"])
        out["details"]["normalization_applied"] = {"reference": N.text(ref.get("stdout", "") + ref.get("stderr", ""), LOG_RULES, prefixes)[1],
                                                   "candidate": N.text(cand.get("stdout", "") + cand.get("stderr", ""), LOG_RULES, prefixes)[1]}
        reports = {}
        for name in spec.get("reports", []):
            rp, cp = ref_cwd / "data" / name, cand_data / name
            if not rp.is_file() or not cp.is_file():
                raise C.Unreadable(f"report {name} missing on the {'reference' if not rp.is_file() else 'candidate'} side")
            try:
                rj, cj = json.loads(rp.read_text()), json.loads(cp.read_text())
            except ValueError:
                raise C.Unreadable(f"report {name} is not JSON") from None
            r = C.json_semantic(rj, cj)
            r["details"]["sha256"] = [P.sha256_file(rp), P.sha256_file(cp)]
            r["details"]["binary_equal"] = r["details"]["sha256"][0] == r["details"]["sha256"][1]
            reports[name] = r
        out["details"]["reports"] = reports
        out["equal"] = out["equal"] and all(r["equal"] for r in reports.values())
        return out

    c = judge(ref, cand, cmp, spec, comparator, criterion, LOG_RULES)
    c["runs"] = {"reference": {"exit": ref.get("exit"), "seconds": ref.get("seconds")},
                 "candidate": {"exit": cand.get("exit"), "seconds": cand.get("seconds")}}
    return c


def tree_compare(ref: dict[str, str], cand: dict[str, str], rules: list[str]) -> dict:
    raw = {"missing": sorted(set(ref) - set(cand)), "extra": sorted(set(cand) - set(ref)),
           "changed": sorted(k for k in set(ref) & set(cand) if ref[k] != cand[k])}
    after, applied = N.tree(raw, rules)
    return {"equal": not any(after.values()), "level": "semantic (tree, declared rules)",
            "details": {"binary_equal": not any(raw.values()), "raw_difference": raw, "after_rules": after,
                        "normalization_applied": applied, "reference": P.listing_digest(ref), "candidate": P.listing_digest(cand)}}


TREE_RULES = ["build-context-metadata"]


def reference_exec(a, docker: X.Docker, ref_cwd: Path, argv: list[str], case: str) -> dict:
    """The reference side: the reference image (default; Python 3.12.16, the candidate's patch) or a host venv."""
    if a.reference_python:
        return X.run_reference(ref_cwd, a.reference_python, argv, a.timeout)
    for p in [ref_cwd, *ref_cwd.rglob("*")]:
        if not p.is_symlink():
            os.chmod(p, 0o777 if p.is_dir() else 0o666)  # the image's non-root user writes data/
    try:
        return docker.run(a.reference_image, f"{case}-ref", argv, ref_cwd, a.timeout, mount_root=True)
    finally:
        docker.release(a.reference_image, f"{case}-rel", ref_cwd)


def reference_python_out(a, docker: X.Docker, code: str, case: str) -> tuple[int, str]:
    if a.reference_python:
        r = subprocess.run([a.reference_python, "-c", code], capture_output=True, text=True)
        return r.returncode, r.stdout
    r = docker.exec_python(a.reference_image, case, code, [])
    return r["exit"], r["stdout"]


def code_tree_case(a, docker: X.Docker, ref_export: Path) -> dict:
    base = {"id": "A-CODE-TREE", "inv": "INV-26", "dimension": "A", "title": "candidate image carries the pinned upstream tree unchanged"}
    common = {"comparator": "tree listing (path + SHA-256 of every file; generated data excluded); binary and semantic levels reported",
              "criterion": "no missing, extra or changed file after the declared rules; the raw binary difference is kept in the result",
              "normalization": TREE_RULES, "evidence": "measured"}
    r = docker.exec_python(a.candidate_image, "a-code-tree", P.TREE_LISTING_PY, ["/opt/upstream"])
    sha = docker.exec_python(a.candidate_image, "a-code-sha", "print(open('/opt/upstream/.upstream-sha').read().strip())", [])
    try:
        cand = json.loads(r["stdout"]) if r["exit"] == 0 else None
    except ValueError:
        cand = None
    if cand is None or sha["exit"] != 0:
        return _case(base, state=S.INCONCLUSIVE, reason="could not read the candidate tree (infrastructure)", **common)
    res = tree_compare(P.tree_listing(ref_export), cand, TREE_RULES)
    res["details"]["candidate_upstream_sha"] = sha["stdout"].strip()
    if sha["stdout"].strip() != a.commit:
        res["equal"] = False
    return _case(base, state=S.EQUIVALENT if res["equal"] else S.DIVERGENT, result=res, **common)


def _freeze_versions(text: str) -> dict:
    out = {}
    for ln in text.splitlines():
        m = re.match(r"^([A-Za-z0-9_.-]+)==([^\s;]+)", ln.strip())
        if m:
            out[m.group(1).lower().replace("_", "-")] = m.group(2)
    return out


def deps_case(a, docker: X.Docker) -> dict:
    base = {"id": "A-DEPENDENCY-PINS", "inv": "INV-27", "dimension": "A", "title": "pinned Python dependencies identical on both sides"}
    common = {"comparator": "aggregates (exact) over the versions of the packages pinned in requirements.txt", "criterion": "identical versions",
              "normalization": [], "evidence": "measured"}
    rc, rout = reference_python_out(a, docker, "import subprocess,sys;sys.stdout.write(subprocess.run([sys.executable,'-m','pip','freeze',"
                                    "'--disable-pip-version-check'],capture_output=True,text=True).stdout)", "a-deps-ref")
    rf = subprocess.CompletedProcess([], rc, rout, "")
    cf = docker.exec_python(a.candidate_image, "a-deps", "import subprocess,sys;sys.stdout.write(subprocess.run([sys.executable,'-m','pip','freeze','--disable-pip-version-check'],capture_output=True,text=True).stdout)", [])
    if rf.returncode != 0 or cf["exit"] != 0:
        return _case(base, state=S.INCONCLUSIVE, reason="pip freeze failed on one side (infrastructure)", **common)
    keys = [p.lower() for p in PINNED_PACKAGES]
    r, c = _freeze_versions(rf.stdout), _freeze_versions(cf["stdout"])
    ref = {k: r.get(k) for k in keys}
    cand = {k: c.get(k) for k in keys}
    if any(v is None for v in ref.values()):
        return _case(base, state=S.INCONCLUSIVE, reason="a pinned package is missing from the reference environment", **common)
    res = C.aggregates(ref, cand)
    res["details"]["reference"], res["details"]["candidate"] = ref, cand
    all_r, all_c = set(r.items()), set(c.items())
    res["details"]["unpinned_transitive_differences"] = sorted(k for k, _ in all_r ^ all_c)
    return _case(base, state=S.EQUIVALENT if res["equal"] else S.DIVERGENT, result=res, **common)


def synthea_retro_case() -> dict:
    p = ROOT / "docs/evidence/v0.3.0/images/synthea-equivalence.json"
    base = {"id": "A-SYN-RETRO", "inv": "INV-06", "dimension": "A",
            "title": "Synthea record multisets: pipeline-image layout vs generator image (retrospective, 2026-12-11)"}
    common = {"comparator": "records_multiset per NDJSON file (raw lines, Counter)", "criterion": "identical multisets in all 3 runs",
              "normalization": [], "evidence": "retrospective"}
    try:
        d = json.loads(p.read_text())
    except (OSError, ValueError):
        return _case(base, state=S.INCONCLUSIVE, reason="retrospective artifact unreadable", **common)
    ok = d.get("result", {}).get("sorted_content_identical_all_runs") is True and d.get("multiset_check", {}).get("all_equal_3_runs") is True
    return _case(base, state=S.EQUIVALENT if ok else S.DIVERGENT, artifact={"path": str(p.relative_to(ROOT)), "sha256": P.sha256_file(p)},
                 scope="both sides are GCP image layouts running upstream's generate_synthea.sh unchanged with the same seeds; "
                       "this is NOT a comparison with an upstream host run and NOT a new run (the generator image stays blocked)",
                 result={"equal": ok, "level": "semantic (record multiset)", "details": {"files": d.get("result", {}).get("files"),
                                                                                       "records_total": d.get("result", {}).get("records_total"),
                                                                                       "byte_identical_same_image_twice": d.get("result", {}).get("byte_identical_same_image_twice")}},
                 **common)


def inventory_cases() -> list[dict]:
    inv = json.loads(INVENTORY.read_text())
    out = []
    for row in inv["rows"]:
        if row["state"] == "measured_in_0.5-01":
            continue
        base = {"id": f"INV-CASE-{row['id'][4:]}", "inv": row["id"], "dimension": row["dimension"], "title": f"{row['area']}: {row['functionality']}"}
        common = {"comparator": row["comparator"], "criterion": row["criterion"], "normalization": [], "evidence": "none"}
        if row["state"] == "blocked":
            out.append(_case(base, state=S.BLOCKED, gate=row["gate"], **common))
        elif row["state"] == "not_applicable":
            out.append(_case(base, state=S.NOT_APPLICABLE, reason=row["reason"], **common))
        else:
            out.append(_case(base, state=S.NOT_EXECUTED, reason=row.get("reason", "not run"), **common))
    return out


def build_record(cases: list[dict], meta: dict) -> dict:
    rec = {"schema": K.SCHEMA, "run": meta["run"], "baseline": meta["baseline"], "candidate": meta["candidate"],
           "seeds": {"PYTHONHASHSEED": "0", "note": "the measured checks carry their own fixed seeds (public_names: generator random state; "
                                                      "no Synthea run); Synthea seeds 42/42 apply only to the retrospective case"},
           "dataset": {"class": "synthetic_fixture", "note": "upstream's own committed fixtures and the pinned SQL on FHIR suite; no Synthea or legacy data generated"},
           "configuration": meta["configuration"], "versions": meta["versions"], "dependencies": meta["dependencies"], "cases": cases,
           "verdict": S.aggregate(cases), "provenance": meta["provenance"], "limitations": meta["limitations"]}
    errs = K.validate(rec)
    if errs:
        raise ValueError("run record invalid: " + "; ".join(errs))
    return rec


def to_cec(rec: dict, commit: str) -> dict:
    tests = []
    for c in rec["cases"]:
        outcome, status = S.cec_pair(c["state"], c["evidence"])
        t = {"id": c["id"], "title": c["title"], "outcome": outcome, "status": status,
             "finding": f"{c['state']} (dimension {c['dimension']}; {S.DOC08_CLASS[c['state']]})"
                        + (f"; gate: {c['gate']}" if c.get("gate") else "") + (f"; {c['reason']}" if c.get("reason") else "")}
        tests.append(t)
    r, w = rec["run"], rec["run"]["window"]
    return {
        "schema": "pdr.cec/1.0",
        "experiment": {"id": r["id"], "title": "0.5-01 offline functional-equivalence harness, local run", "kind": "rehearsal",
                       "authorization": "A-22", "collection_mode": "live",
                       "classification": {"status": "partial", "summary": f"local offline comparison; global verdict {rec['verdict']['state']} "
                                          "(blocked and not executed cases kept); no cloud"},
                       "window": {"start": w["start"], "end": w["end"]}},
        "provider": {"name": "local", "region": {"value": None, "status": "not_applicable", "note": "local run, no cloud region"}},
        "application": {"repository": "payer-data-readiness-gcp", "version": "0.5-01", "commit": commit,
                        "upstream": {"tag": rec["baseline"]["tag"], "commit": rec["baseline"]["commit"]}},
        "lifecycle": {"checkpoints": [
            {"name": "preflight", "status": "observed", "source": "baseline pin verified against upstream.lock and the read-only copy"},
            {"name": "functional_tests", "status": "partial", "source": "measured cases only", "limitations": ["blocked and not executed cases did not run"]},
            {"name": "cleanup", "status": "observed", "source": "run-labelled containers and run directories removed"},
            {"name": "financial_reconciliation", "status": "not_applicable", "source": "no cloud resource", "limitations": ["local run; no cost incurred"]}]},
        "tests": tests,
        "metrics": [],
        "costs": {"original_currency": "USD", "entries": [
            {"kind": "billed_gross", "value": {"value": None, "status": "not_applicable", "note": "no cloud call and no cloud resource; local machine only"},
             "currency": "USD"}],
                  "reconciliation": {"status": "not_applicable", "next_reading": "none: no cloud resource"}},
        "cleanup": {"status": "observed", "verified_by": "docker ps -a by the run label; run directories removed",
                    "started_at": w["end"], "finished_at": w["end"],
                    "residuals": [{"key": "containers_left", "value": {"value": len(rec["run"].get("cleanup", {}).get("left_after", [])),
                                                                       "status": "observed", "unit": "count"}}]},
        "provenance": {"sources": [{"path": "tools/equivalence/run.py", "sha256": P.sha256_file(Path(__file__)), "role": "original"},
                                   {"path": "upstream.lock", "sha256": P.sha256_file(ROOT / "upstream.lock"), "role": "original"}],
                       "transformations": ["equivalence run record -> CEC tests (states mapped by tools/equivalence/states.py)"],
                       "generator": {"name": "tools.equivalence", "version": VERSION}},
        "limitations": rec["limitations"],
    }


def publish(rec: dict, cec: dict, out: Path, staging_root: Path | None) -> dict:
    from tools.eef import eef as cli
    from tools.security import safe_publish as SP
    from tools.security.evidence_sanitizer import EvidenceSanitizer
    san = EvidenceSanitizer()

    def gen(stage: Path) -> None:
        san.persist(rec, stage / "run-record.json")
        san.persist(json.loads(INVENTORY.read_text()), stage / "inventory.json")
        from tools.equivalence import adversarial
        san.persist(adversarial.run_all(), stage / "adversarial-simulated.json")
        san.persist(cec, stage / "cec.json")
        clean = json.loads((stage / "cec.json").read_text())
        errs = cli.write_report(clean, stage / "report", "gcp", ["tools/equivalence/run.py"])
        if errs:
            raise SP.PublishRefused(f"report generation refused by the kit ({len(errs)} contract error(s))")
        san.persist({"sanitization": san.report(), "note": "counts per kind only"}, stage / "SANITIZATION-REPORT.json")

    return SP.publish(gen, out, san, staging_root=staging_root, manifest_dirs=("report",))


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", type=Path, default=None, help="reference environment root (tools/equivalence/reference_env.py)")
    ap.add_argument("--reference-copy", type=Path, default=None, help="read-only clone of the pinned tag (default: under --root)")
    ap.add_argument("--reference-image", default=None, help="reference image (default: reference_env.IMAGE)")
    ap.add_argument("--reference-python", default=None, help="host venv interpreter instead of the reference image (control)")
    ap.add_argument("--candidate-image", default="pdrgcp/pipeline:0.3.0-local")
    ap.add_argument("--sof-suite", type=Path, default=None, help="the SQL on FHIR suite at the pinned commit (default: under --root)")
    ap.add_argument("--work", type=Path, required=True, help="private working directory (outside the repository)")
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--timeout", type=float, default=300)
    a = ap.parse_args(argv)
    from tools.equivalence import reference_env as RE
    env_root = (a.root or RE.default_root()).resolve()
    a.reference_copy = a.reference_copy or env_root / "upstream-v3.10.0"
    a.sof_suite = a.sof_suite or env_root / f"sof-suite-{RE.SUITE_COMMIT[:8]}"
    if not a.reference_python:
        a.reference_image = a.reference_image or RE.IMAGE
    repo_commit = subprocess.run(["git", "-C", str(ROOT), "rev-parse", "--short=12", "HEAD"], capture_output=True, text=True).stdout.strip() or "0000000"
    pin = P.pinned()
    a.commit = pin["commit"]
    head = subprocess.run(["git", "-C", str(a.reference_copy), "rev-parse", "HEAD"], capture_output=True, text=True).stdout.strip()
    P.check_baseline({"repository": pin["repository"], "version": pin["version"], "commit": head})
    run_id = a.run_id or "eq" + dt.datetime.now(dt.UTC).strftime("%Y%m%d%H%M%S")
    work = a.work / run_id
    work.mkdir(parents=True, exist_ok=False)
    docker = X.Docker(run_id)
    image_id = docker.image_id(a.candidate_image)
    if image_id is None:
        print("candidate image not found locally", file=sys.stderr)
        return 2
    start = _now()
    cases = []
    try:
        ref_export = X.export_checkout(a.reference_copy, work, pin["commit"])
        cases.append(code_tree_case(a, docker, ref_export))
        cases.append(deps_case(a, docker))
        for spec in MEASURED:
            cases.append(measured_case(spec, a, docker, work, ref_export))
            print(f"{cases[-1]['id']}: {cases[-1]['state']}")
        cases.append(synthea_retro_case())
        cases.extend(inventory_cases())
    finally:
        cleanup = docker.cleanup()
        X.remove_owned(work)
    end = _now()
    ref_py = reference_python_out(a, docker, "import sys,duckdb;print(sys.version.split()[0], duckdb.__version__)", "versions-ref")[1].split()
    cand_py = docker.exec_python(a.candidate_image, "versions", "import sys,duckdb;print(sys.version.split()[0], duckdb.__version__)", [])
    docker.cleanup()
    suite = P.tree_digest(a.sof_suite)
    meta = {
        "run": {"id": run_id, "harness_version": VERSION, "window": {"start": start, "end": end},
                "host": "local developer machine (not GCP)", "cleanup": cleanup, "isolation": {
                    "candidate": "docker run --rm --network none --cap-drop ALL --security-opt no-new-privileges, run label, one run-owned data mount, no environment, no credentials",
                    "reference": ("fresh git-archive export per case in a private work directory; the read-only copy is never written; "
                                  + ("host venv (control)" if a.reference_python else
                                     "reference image (python:3.12-slim digest of upstream.lock + hashed upstream requirements), "
                                     "same container isolation as the candidate"))}},
        "baseline": {**pin, "reference_copy": "read-only shallow clone of the tag, outside the active repositories",
                     "verified_head": head},
        "candidate": {"kind": "GCP pipeline runtime image (local build)", "image": a.candidate_image, "image_id": image_id},
        "configuration": {"log_normalization": LOG_RULES, "timeout_s": a.timeout},
        "versions": {"reference_python": ref_py[0] if ref_py else None, "reference_duckdb": ref_py[1] if len(ref_py) > 1 else None,
                     "candidate_python": (cand_py["stdout"].split() or [None])[0],
                     "candidate_duckdb": (cand_py["stdout"].split() + [None, None])[1]},
        "dependencies": {"pinned": list(PINNED_PACKAGES), "sof_suite": {"repository": "FHIR/sql-on-fhir.js",
                                                                       "commit": "0821b673346bb859658dfc65f6b4808c23e028db", **suite}},
        "provenance": {"harness": {"path": "tools/equivalence", "version": VERSION}, "inventory_sha256": P.sha256_file(INVENTORY)},
        "limitations": [
            "local run on one developer machine; not a GCP run and no evidence of GCP behaviour",
            "only upstream checks that run offline without Postgres, HAPI, Java or network were measured; the rest is blocked or not executed",
            ("the reference interpreter is a host Python 3.12 venv (control run for the patch-version variable)" if a.reference_python else
             "the reference runs in a container built from upstream's pinned python:3.12-slim digest, not on upstream's CI runner"),
            "Python versions of both sides are recorded in versions; upstream pins only 3.12",
            "the Synthea case is retrospective (2026-12-11) and compares two GCP image layouts, not an upstream host run",
            "equivalence of the measured dimensions does not imply equivalence of other dimensions or of the whole system",
        ],
    }
    rec = build_record(cases, meta)
    cec = to_cec(rec, repo_commit)
    res = publish(rec, cec, a.out, staging_root=a.work)
    print(json.dumps({"verdict": rec["verdict"]["state"], "counts": rec["verdict"]["counts"], "published": res.get("files")}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
