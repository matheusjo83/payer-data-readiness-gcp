#!/usr/bin/env python3
"""EEF conformance suite, kit 1.0 (contract pdr.cec/1.0).

Runs unchanged in any provider repository that vendors the transfer kit:

    python3 eef/conformance/run.py [DOC_DIR ...] [--json result.json]

Checks:
  K1  the contract schema uses only keywords the bundled validator supports
  K2  every synthetic valid fixture validates
  K3  every synthetic invalid fixture fails for its documented reason
  K4  eef.core imports nothing outside the standard library and eef.core (no provider code)
  K5  each provider document in DOC_DIR validates (schema + semantic rules + platform extension)
  K6  each provider document renders HTML/MD/JSON/CSV/SVG deterministically (two renderings, same bytes)
  K7  the rendered outputs pass the export-format safety scan (no active content, no formulas,
      no sensitive values for the neutral rules)
  K8  each provider document keeps every missing value null (never zero) and labels retrospective
      documents (covered by K5's semantic rules; reported separately for clarity)
  K9  the shared parts (contracts, core, templates, synthetic fixtures, conformance, provider
      template) are byte-identical to KIT-MANIFEST.json, and no file was added to them; when an
      `eef.lock` exists next to the kit, the manifest's own SHA-256 matches it. A provider cannot
      evolve the common core silently.

    --render OUTDIR   also write the HTML/MD/JSON/CSV/SVG report of each document to OUTDIR/<name>/

A provider claims conformance when K1-K9 pass on its own documents. Exit status 0 = conformant.
"""

from __future__ import annotations

import ast
import hashlib
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT.parent))

from eef.core import contract, report  # noqa: E402
from eef.core.sanitize import Sanitizer, scan_path  # noqa: E402

SYN = ROOT / "fixtures" / "synthetic"
STDLIB = set(getattr(sys, "stdlib_module_names", ())) | {"__future__"}


def k1():
    contract.schema()
    contract.platform_schemas()
    return []


def k2():
    return [f"{f.name}: {e}" for f in sorted((SYN / "valid").glob("*.json")) for e in contract.load_and_validate(f)]


def k3():
    out = []
    for e in json.loads((SYN / "invalid" / "expectations.json").read_text()):
        errs = contract.load_and_validate(SYN / "invalid" / e["file"])
        if not any(e["expect"] in x for x in errs):
            out.append(f"{e['file']}: expected an error containing {e['expect']!r}, got {errs[:3]}")
    return out


def k4():
    out = []
    for f in sorted((ROOT / "core").glob("*.py")):
        tree = ast.parse(f.read_text())
        for node in ast.walk(tree):
            names = []
            if isinstance(node, ast.Import):
                names = [a.name for a in node.names]
            elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
                names = [node.module]
            for n in names:
                top = n.split(".")[0]
                if n.startswith("eef.core") or top in STDLIB:
                    continue
                out.append(f"{f.name}: imports {n}")
    return out


SHARED = ("eef/VERSION", "eef/__init__.py", "eef/GOVERNANCE.md", "eef/LICENSE", "eef/core/", "eef/contracts/", "eef/templates/", "eef/fixtures/synthetic/",
          "eef/conformance/", "eef/providers/__init__.py", "eef/providers/_template/")


def _kit_manifest() -> Path | None:
    for cand in (ROOT.parent / "KIT-MANIFEST.json", ROOT.parent / "dist" / "eef" / "KIT-MANIFEST.json"):
        if cand.is_file():
            return cand
    return None


def k9():
    base = ROOT.parent
    man_path = _kit_manifest()
    if man_path is None:
        return ["no KIT-MANIFEST.json next to eef/ (kit) or in dist/eef/ (source): cannot prove the shared parts are unmodified"]
    out = []
    lock = base / "eef.lock"
    if lock.is_file():
        want = json.loads(lock.read_text()).get("kit_manifest_sha256")
        got = hashlib.sha256(man_path.read_bytes()).hexdigest()
        if want != got:
            out.append(f"eef.lock kit_manifest_sha256 {want} does not match KIT-MANIFEST.json {got}")
    man = json.loads(man_path.read_text())
    listed = {e["path"]: e["sha256"] for e in man["files"]}
    for path, sha in sorted(listed.items()):
        f = base / path
        if not f.is_file():
            out.append(f"missing shared file: {path}")
        elif hashlib.sha256(f.read_bytes()).hexdigest() != sha:
            out.append(f"shared file modified: {path} (propagate fixes through a new kit version, not local edits)")
    for prefix in SHARED:
        p = base / prefix
        files = [p] if p.is_file() else [x for x in p.rglob("*") if x.is_file()] if p.is_dir() else []
        for f in files:
            rel = f.relative_to(base).as_posix()
            if "__pycache__" in f.parts or f.suffix == ".pyc":
                continue
            if rel not in listed:
                out.append(f"file added to a shared part: {rel}")
    return out


def _docs(dirs):
    for d in dirs:
        p = Path(d)
        files = [p] if p.is_file() else sorted(x for x in p.rglob("*.json") if x.name not in ("MANIFEST.json", "expectations.json"))
        for f in files:
            try:
                doc = json.loads(f.read_text())
            except json.JSONDecodeError:
                continue
            if isinstance(doc, dict) and str(doc.get("schema", "")).startswith("pdr.cec/"):
                yield f, doc


def k5_to_k8(dirs, render=None):
    res = {"K5": [], "K6": [], "K7": [], "K8": []}
    n = 0
    for f, doc in _docs(dirs):
        n += 1
        errs = contract.validate(doc)
        res["K5"] += [f"{f}: {e}" for e in errs if "never zero" not in e and "retrospective" not in e]
        res["K8"] += [f"{f}: {e}" for e in errs if "never zero" in e or "retrospective" in e]
        if errs:
            continue
        if render:
            report.generate(doc, Path(render) / f.stem)
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            fa, fb = report.generate(doc, Path(a)), report.generate(doc, Path(b))
            ha = [(x.name, hashlib.sha256(x.read_bytes()).hexdigest()) for x in fa]
            hb = [(x.name, hashlib.sha256(x.read_bytes()).hexdigest()) for x in fb]
            if ha != hb:
                res["K6"].append(f"{f}: rendering is not deterministic")
            res["K7"] += [f"{f}: {x['path']} {x['kind']} {x['detail']}" for x in scan_path(Path(a), Sanitizer(), root=Path(a))]
    return res, n


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    out_json = None
    if "--json" in argv:
        i = argv.index("--json")
        out_json = argv[i + 1]
        del argv[i:i + 2]
    render = None
    if "--render" in argv:
        i = argv.index("--render")
        render = argv[i + 1]
        del argv[i:i + 2]
    results = {"K1": k1(), "K2": k2(), "K3": k3(), "K4": k4(), "K9": k9()}
    docs = 0
    if argv:
        more, docs = k5_to_k8(argv, render)
        results.update(more)
    for k in sorted(results):
        status = "pass" if not results[k] else "FAIL"
        print(f"{k} {status}" + ("" if not results[k] else f" ({len(results[k])})"))
        for e in results[k][:20]:
            print("   " + e)
    if argv:
        print(f"provider documents checked: {docs}")
        if docs == 0:
            print("K5-K8 FAIL: no pdr.cec document found")
            results["K5"].append("no document")
    if out_json:
        Path(out_json).write_text(json.dumps({"kit": (ROOT / "VERSION").read_text().strip(), "documents": docs,
                                              "results": {k: {"pass": not v, "errors": v} for k, v in sorted(results.items())}},
                                             indent=1, sort_keys=True) + "\n")
    return 0 if all(not v for v in results.values()) else 1


if __name__ == "__main__":
    sys.exit(main())
