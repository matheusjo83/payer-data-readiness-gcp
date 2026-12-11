#!/usr/bin/env python3
"""Compare the package sets of freshly built images with the committed evidence (A-09 §6.6, §6.7).

    tools/images/compare.py --committed docs/evidence/v0.3.0/images --built <dir>

Images pulled by digest must have identical package sets (exit 1 otherwise: the digest pin did not
hold). Built images may differ (apt and pip resolve at build time): the differences are reported,
never hidden, and do not fail the run. Docker builds are not bit-reproducible here; this is the
reproducibility check this project can make (package names and versions).
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from inventory import sbom_packages  # noqa: E402


def compare(committed: Path, built: Path) -> dict:
    a = {i["name"]: i for i in json.loads((committed / "images-summary.json").read_text())["images"]}
    b = {i["name"]: i for i in json.loads((built / "images-summary.json").read_text())["images"]}
    out = {"images": {}, "errors": []}
    for name in sorted(a.keys() | b.keys()):
        if name not in a or name not in b:
            out["images"][name] = {"status": "only in " + ("built" if name in b else "committed")}
            continue
        pa, pb = sbom_packages(committed / a[name]["sbom"]), sbom_packages(built / b[name]["sbom"])
        diff = {"added": sorted(set(pb) - set(pa)), "removed": sorted(set(pa) - set(pb)),
                "changed": sorted(f"{k} {pa[k]} -> {pb[k]}" for k in pa.keys() & pb.keys() if pa[k] != pb[k])}
        pulled = "build" not in a[name]["kind"] and "Dockerfile" not in a[name]["kind"] and "derived" not in a[name]["kind"]
        same = not any(diff.values())
        out["images"][name] = {"pulled_by_digest": pulled, "identical_packages": same,
                               **{k: v[:30] for k, v in diff.items()}, "counts": {k: len(v) for k, v in diff.items()}}
        if pulled and not same:
            out["errors"].append(f"{name}: pulled by digest but its packages differ from the committed SBOM")
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--committed", type=Path, required=True)
    ap.add_argument("--built", type=Path, required=True)
    a = ap.parse_args(argv)
    res = compare(a.committed, a.built)
    print(json.dumps(res, indent=1))
    return 1 if res["errors"] else 0


if __name__ == "__main__":
    sys.exit(main())
