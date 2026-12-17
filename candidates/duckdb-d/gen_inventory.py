"""R1: compiled-component inventory (`pdr.embedded-components/1.0`) of the built DuckDB module. pdr: security-relevant

Runs in the build stage. Inputs: the built wheel (the artifact is its `_duckdb` extension module, hashed from the
wheel's bytes, never imported) and the SPDX documents vcpkg writes per installed port. Every installed port becomes
a component with the version vcpkg built and a CPE from the fixed table below; a port missing from the table keeps
`cpe: null`, which SG1 refuses (an unidentified relevant component is never treated as clean). Build helper ports
(vcpkg-*) are not linked and are skipped by name. DuckDB itself is listed with its pinned version.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
import zipfile
from pathlib import Path

SCHEMA = "pdr.embedded-components/1.0"
CPE = {  # vendor:product as the NVD dictionary names them
    "openssl": "openssl:openssl", "curl": "haxx:curl", "libpq": "postgresql:postgresql", "zlib": "zlib:zlib",
    "lz4": "lz4_project:lz4", "roaring": "roaringbitmap:croaring",
}
INFERRED = {"roaring"}  # no NVD dictionary entry: the CPE is a query key, not a confirmed identity (doc 58 §7)
# Contract 1.3 (doc 59): the source an inferred component was compiled from, for the supplementary advisory query.
# commit: what tag v5.2.3 points to (tag object 03ab3b9a..., read-only API lookup 2026-12-17); control: a commit OSV
# lists as affected by OSV-2023-155 and OSV-2023-165 (introduced), which must come back or coverage is not shown.
SOURCES = {"roaring": {"repo": "https://github.com/RoaringBitmap/CRoaring", "tag": "v5.2.3",
                       "commit": "f2b1a55bcfa49ec986539b05b603e26a3adcc95c", "input": "inputs/croaring.tar.gz",
                       "control": {"commit": "95de500c8dcbf2ba01c2677fe9097ce7db2f4f70",
                                   "expect": ["OSV-2023-155", "OSV-2023-165"]}}}
IMAGE_PREFIX = "usr/local/lib/python3.12/site-packages/"  # where pip installs the module in the runtime image [H]
NOT_LINKED_PREFIX = "vcpkg-"


def module_from_wheel(wheel: Path) -> tuple[str, str]:
    with zipfile.ZipFile(wheel) as z:
        names = [n for n in z.namelist() if n.rsplit("/", 1)[-1].startswith("_duckdb") and n.endswith(".so")]
        if len(names) != 1:
            raise SystemExit(f"expected exactly one _duckdb module in the wheel, found {names}")
        return names[0], hashlib.sha256(z.read(names[0])).hexdigest()


def ports(share: Path) -> list[tuple[str, str]]:
    out = []
    for spdx in sorted(share.glob("*/vcpkg.spdx.json")):
        doc = json.loads(spdx.read_bytes())
        name = spdx.parent.name
        if name.startswith(NOT_LINKED_PREFIX):
            continue
        pkg = next((p for p in doc.get("packages", []) if p.get("name") == name), None)
        if pkg is None or not pkg.get("versionInfo"):
            raise SystemExit(f"{name}: no version in its SPDX document")
        out.append((name, str(pkg["versionInfo"]).split("#", 1)[0]))
    return out


def inventory(wheel: Path, share: Path, prefix: str = "") -> dict:
    """`prefix`: the module's directory in the final image, so the artifact name is the built component's image path."""
    path, sha = module_from_wheel(wheel)
    path = prefix + path
    comps = [{"name": "duckdb", "version": "1.5.6", "cpe": "cpe:2.3:a:duckdb:duckdb:1.5.6:*:*:*:*:*:*:*",
              "evidence": "pinned source 069cc9f9b5be802405797faecc284961b07c70ef"}]
    for name, version in ports(share):
        vp = CPE.get(name)
        c = {"name": name, "version": version, "cpe": f"cpe:2.3:a:{vp}:{version}:*:*:*:*:*:*:*" if vp else None,
             "evidence": f"vcpkg SPDX share/{name}/vcpkg.spdx.json"}
        if name in INFERRED:
            c["cpe_status"] = "inferred"
            c["evidence"] += "; CPE inferred (no dictionary entry), not a confirmed identity"
            c["source"] = SOURCES[name]
        comps.append(c)
    return {"schema": SCHEMA, "artifacts": [{"name": path, "sha256": sha, "components": comps}]}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--wheel", required=True, type=Path)
    ap.add_argument("--spdx", required=True, type=Path)
    ap.add_argument("--out", required=True, type=Path)
    ap.add_argument("--image-prefix", default=IMAGE_PREFIX)
    a = ap.parse_args(argv)
    a.out.write_text(json.dumps(inventory(a.wheel, a.spdx, a.image_prefix), indent=1, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
