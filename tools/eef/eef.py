#!/usr/bin/env python3
"""Experimental Evidence Framework command line (ADR 0015). Offline only: no command calls a
cloud API.

    python3 tools/eef/eef.py validate DOC.json...
    python3 tools/eef/eef.py compare {provider,version} LEFT.json RIGHT.json
    python3 tools/eef/eef.py report DOC.json OUTDIR [--provider gcp] [--style STYLE.json]
    python3 tools/eef/eef.py retro {g08,s01,s02,all} [--out docs/evidence/eef/retro]
    python3 tools/eef/eef.py scan PATH...
    python3 tools/eef/eef.py dictionary [--check]
    python3 tools/eef/eef.py collectors-table
    python3 tools/eef/eef.py conformance [DOC_DIR] [--provider gcp]
    python3 tools/eef/eef.py package [--out dist/eef] [--check]

Reports and manifests are deterministic; the manifest's generated_at comes from
SOURCE_DATE_EPOCH when set (the committed retrospective outputs use it).
"""

from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

from eef import KIT_VERSION  # noqa: E402
from eef.core import contract, dictionary, report  # noqa: E402
from eef.core.manifest import Manifest  # noqa: E402
from eef.core.sanitize import Sanitizer, scan_path  # noqa: E402
from tools.eef import baseline  # noqa: E402


def _generated_at() -> str:
    epoch = os.environ.get("SOURCE_DATE_EPOCH")
    t = dt.datetime.fromtimestamp(int(epoch), dt.UTC) if epoch else dt.datetime.now(dt.UTC)
    return t.isoformat(timespec="seconds").replace("+00:00", "Z")


def provider_parts(name: str | None):
    if name == "gcp":
        from eef.providers.gcp import patterns, style
        return [patterns.PACK], style.STYLE
    return [], None


def write_report(doc: dict, out: Path, provider: str | None, origin: list[str], style_file: str | None = None) -> list[str]:
    errs = contract.validate(doc) or baseline.errors(doc)
    if errs:
        return errs
    out.mkdir(parents=True, exist_ok=True)
    packs, style = provider_parts(provider)
    if style_file:
        style = json.loads(Path(style_file).read_text())
    san = Sanitizer(packs=packs)
    files = report.generate(doc, out, style)
    m = Manifest(out, {"name": "eef", "version": KIT_VERSION}, doc["application"]["commit"], doc["schema"], san)
    m.limitations = list(doc["limitations"])
    origins = sorted(origin)
    for f in files:
        m.add(f, "derived", "eef.core.report " + ("contract document" if f.name == "cec.json" else "rendering of cec.json"),
              derived_from=origins if f.name == "cec.json" else ["cec.json"])
    man = m.write(out / "MANIFEST.json", _generated_at())
    bad = [e["path"] for e in man["entries"] if e["sanitization"]["status"] != "clean"]
    return [f"sanitization findings in {p}" for p in bad]


def cmd_validate(a) -> int:
    rc = 0
    for p in a.docs:
        doc = json.loads(Path(p).read_text())
        errs = contract.validate(doc) or baseline.errors(doc)
        print(f"{p}: {'valid' if not errs else str(len(errs)) + ' error(s)'}")
        for e in errs:
            print("  " + e)
        rc |= bool(errs)
    return rc


def cmd_compare(a) -> int:
    docs = [json.loads(Path(p).read_text()) for p in (a.left, a.right)]
    why = [f"invalid: {e}" for d in docs for e in contract.validate(d)] or baseline.compare(*docs, a.question)
    print("\n".join(why) if why else "the conditions allow the comparison; it is not a ranking")
    return 1 if why else 0


def cmd_report(a) -> int:
    doc = json.loads(Path(a.doc).read_text())
    errs = write_report(doc, Path(a.outdir), a.provider, [f"input:{Path(a.doc).name}"], a.style)
    for e in errs:
        print(e)
    return 1 if errs else 0


def cmd_retro(a) -> int:
    from eef.providers.gcp import retro
    names = list(retro.BUILDERS) if a.which == "all" else [a.which]
    rc = 0
    for n in names:
        doc = retro.BUILDERS[n]()
        origin = ["repo:" + s["path"] for s in doc["provenance"]["sources"]] + ["repo:cost/ledger.json"]
        errs = write_report(doc, Path(a.out) / n, "gcp", origin)
        print(f"{n}: {'ok' if not errs else errs}")
        rc |= bool(errs)
    return rc


def cmd_scan(a) -> int:
    packs, _ = provider_parts(a.provider)
    san = Sanitizer(packs=packs)
    findings = []
    for p in a.paths:
        findings += scan_path(Path(p), san)
    for f in findings:
        print(f"{f['path']}: {f['kind']} {f['detail']}")
    print(f"{len(findings)} finding(s)")
    return 1 if findings else 0


def cmd_dictionary(a) -> int:
    target = REPO / "eef" / "contracts" / "field-dictionary.md"
    text = dictionary.render()
    if a.check:
        ok = target.read_text() == text
        print("field dictionary " + ("up to date" if ok else "OUT OF DATE: run tools/eef/eef.py dictionary"))
        return 0 if ok else 1
    target.write_text(text)
    print(f"wrote {target.relative_to(REPO)}")
    return 0


def cmd_collectors(a) -> int:
    from eef.providers.gcp import catalog
    sys.stdout.write(catalog.markdown_table())
    return 0


def cmd_conformance(a) -> int:
    from eef.conformance import run
    return run.main([a.doc_dir] if a.doc_dir else [])


def cmd_package(a) -> int:
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    import package
    return package.main(a.out, a.check)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("validate")
    p.add_argument("docs", nargs="+")
    p.set_defaults(fn=cmd_validate)
    p = sub.add_parser("compare")
    p.add_argument("question", choices=sorted(baseline.SAME))
    p.add_argument("left")
    p.add_argument("right")
    p.set_defaults(fn=cmd_compare)
    p = sub.add_parser("report")
    p.add_argument("doc")
    p.add_argument("outdir")
    p.add_argument("--provider", choices=["gcp"], default=None)
    p.add_argument("--style", help="diagram style pack (JSON), e.g. eef/fixtures/synthetic/styles/aws-example.json")
    p.set_defaults(fn=cmd_report)
    p = sub.add_parser("retro")
    p.add_argument("which", choices=["g08", "s01", "s02", "all"])
    p.add_argument("--out", default=str(REPO / "docs" / "evidence" / "eef" / "retro"))
    p.set_defaults(fn=cmd_retro)
    p = sub.add_parser("scan")
    p.add_argument("paths", nargs="+")
    p.add_argument("--provider", choices=["gcp"], default="gcp")
    p.set_defaults(fn=cmd_scan)
    p = sub.add_parser("dictionary")
    p.add_argument("--check", action="store_true")
    p.set_defaults(fn=cmd_dictionary)
    p = sub.add_parser("collectors-table")
    p.set_defaults(fn=cmd_collectors)
    p = sub.add_parser("conformance")
    p.add_argument("doc_dir", nargs="?")
    p.set_defaults(fn=cmd_conformance)
    p = sub.add_parser("package")
    p.add_argument("--out", default=str(REPO / "dist" / "eef"))
    p.add_argument("--check", action="store_true")
    p.set_defaults(fn=cmd_package)
    a = ap.parse_args(argv)
    return a.fn(a)


if __name__ == "__main__":
    sys.exit(main())
