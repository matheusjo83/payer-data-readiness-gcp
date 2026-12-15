#!/usr/bin/env python3
"""Static inventory of a Java archive (WAR, fat JAR) and its nested jars (A-25 phase 1).

Reads only ZIP metadata and small text entries: `pom.properties`, `MANIFEST.MF` and
`*version*.properties` files. It never executes, loads or decompiles classes, and never
writes extracted content to disk. Purpose: find what an SBOM can miss.
- jars without Maven metadata;
- jars carrying several components (shaded or fat);
- relocated packages;
- native libraries;
- nested archives.

Usage:
  python3 -I tools/images/archive_inventory.py ARCHIVE --out inventory.json [--sbom sbom.spdx.json.gz]

Limits (refuse rather than truncate silently):
- outer archive entries: MAX_ENTRIES;
- nested jar size: MAX_NESTED_BYTES;
- nested jar count: MAX_NESTED;
- nesting depth: MAX_DEPTH (deeper archives are listed, not opened);
- small text entries: MAX_SMALL_BYTES;
- total bytes read: MAX_TOTAL_BYTES.
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import sys
import zipfile
from pathlib import PurePosixPath

SCHEMA = "pdr.archive-inventory/1.0"
MAX_ENTRIES = 200_000
MAX_NESTED = 2_000
MAX_NESTED_BYTES = 128 << 20
MAX_SMALL_BYTES = 1 << 20
MAX_TOTAL_BYTES = 4 << 30
MAX_DEPTH = 2

ARCHIVE_SUFFIXES = (".jar", ".war", ".ear", ".zip")
NATIVE_RE = re.compile(r"\.(so(\.\d+)*|dll|dylib|jnilib)$", re.I)
VERSION_FILE_RE = re.compile(r"(^|/)[^/]*version[^/]*\.properties$", re.I)
RELOCATION_RE = re.compile(r"(^|/)(shaded|shadow|repackaged|relocated|thirdparty|third_party|vendor|internal/shaded)(/|$)", re.I)
MANIFEST_KEYS = ("Implementation-Title", "Implementation-Version", "Implementation-Vendor",
                 "Bundle-SymbolicName", "Bundle-Version", "Automatic-Module-Name",
                 "Specification-Version", "Multi-Release")


class LimitError(Exception):
    pass


class Budget:
    def __init__(self, total: int = MAX_TOTAL_BYTES):
        self.left = total

    def take(self, n: int) -> None:
        self.left -= n
        if self.left < 0:
            raise LimitError("total read budget exceeded")


def _small(zf: zipfile.ZipFile, info: zipfile.ZipInfo, budget: Budget) -> str | None:
    if info.file_size > MAX_SMALL_BYTES:
        return None
    budget.take(info.file_size)
    return zf.read(info).decode("utf-8", "replace")


def _props(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line[0] in "#!" or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip()
    return out


def _manifest(text: str) -> dict:
    out, last = {}, None
    for line in text.splitlines():
        if line.startswith(" ") and last:
            out[last] += line[1:]
            continue
        if ":" in line:
            k, v = line.split(":", 1)
            last = k.strip()
            out[last] = v.strip()
    return {k: out[k] for k in MANIFEST_KEYS if k in out}


def _top_packages(names: list[str], depth: int = 3) -> dict[str, int]:
    pk: dict[str, int] = {}
    for n in names:
        if not n.endswith(".class") or n.startswith("META-INF/"):
            continue
        parts = n.split("/")[:-1]
        if parts[:2] == ["META-INF", "versions"]:
            parts = parts[3:]
        if not parts:
            continue
        key = ".".join(parts[:depth])
        pk[key] = pk.get(key, 0) + 1
    return dict(sorted(pk.items()))


def describe(zf: zipfile.ZipFile, budget: Budget, depth: int, path: str) -> dict:
    infos = zf.infolist()
    if len(infos) > MAX_ENTRIES:
        raise LimitError(f"{path}: {len(infos)} entries > {MAX_ENTRIES}")
    names = [i.filename for i in infos]
    poms, versions, natives, nested_names = [], [], [], []
    manifest = {}
    for i in infos:
        n = i.filename
        if n.endswith("/pom.properties") and n.startswith("META-INF/maven/"):
            t = _small(zf, i, budget)
            if t is not None:
                p = _props(t)
                poms.append({"groupId": p.get("groupId"), "artifactId": p.get("artifactId"),
                             "version": p.get("version"), "path": n})
        elif n == "META-INF/MANIFEST.MF":
            t = _small(zf, i, budget)
            manifest = _manifest(t) if t is not None else {}
        elif VERSION_FILE_RE.search(n) and not n.startswith("META-INF/maven/"):
            t = _small(zf, i, budget)
            if t is not None:
                p = _props(t)
                keep = {k: v for k, v in p.items() if re.search(r"version|build", k, re.I)}
                versions.append({"path": n, "properties": dict(list(keep.items())[:6])})
        if NATIVE_RE.search(n):
            natives.append(n)
        if n.lower().endswith(ARCHIVE_SUFFIXES) and not n.endswith("/"):
            nested_names.append(n)
    pk = _top_packages(names)
    relocated = sorted({".".join(n.split("/")[:-1]) for n in names
                        if n.endswith(".class") and RELOCATION_RE.search(n)})
    return {
        "path": path,
        "entries": len(infos),
        "classes": sum(1 for n in names if n.endswith(".class")),
        "pom_properties": poms,
        "manifest": manifest,
        "version_files": versions,
        "native_files": natives,
        "nested_archives": nested_names,
        "top_packages": pk,
        "relocated_packages": relocated[:50],
        "relocated_packages_total": len(relocated),
        "depth": depth,
    }


def inventory(archive: str, budget: Budget | None = None) -> dict:
    budget = budget or Budget()
    with zipfile.ZipFile(archive) as outer:
        top = describe(outer, budget, 0, PurePosixPath(archive).name)
        nested = []
        if len(top["nested_archives"]) > MAX_NESTED:
            raise LimitError(f"{len(top['nested_archives'])} nested archives > {MAX_NESTED}")
        for name in top["nested_archives"]:
            info = outer.getinfo(name)
            rec = {"path": name, "size": info.file_size,
                   "compression": "stored" if info.compress_type == zipfile.ZIP_STORED else "deflated"}
            if info.file_size > MAX_NESTED_BYTES:
                rec["skipped"] = "size limit"
                nested.append(rec)
                continue
            budget.take(info.file_size)
            data = outer.read(info)
            rec["sha256"] = hashlib.sha256(data).hexdigest()
            try:
                with zipfile.ZipFile(io.BytesIO(data)) as inner:
                    d = describe(inner, budget, 1, name)
            except zipfile.BadZipFile:
                rec["skipped"] = "not a zip"
                nested.append(rec)
                continue
            if MAX_DEPTH <= 1:
                d["nested_archives_not_opened"] = d["nested_archives"]
            rec.update({k: v for k, v in d.items() if k != "path"})
            nested.append(rec)
    return {"schema": SCHEMA, "archive": top, "nested": nested,
            "limits": {"max_entries": MAX_ENTRIES, "max_nested": MAX_NESTED,
                       "max_nested_bytes": MAX_NESTED_BYTES, "max_small_bytes": MAX_SMALL_BYTES,
                       "max_total_bytes": MAX_TOTAL_BYTES, "max_depth": MAX_DEPTH}}


def classify(inv: dict) -> dict:
    """Coverage classes for each nested jar (no judgement about vulnerability)."""
    out = {"no_maven_metadata": [], "multiple_components": [], "relocated_packages": [],
           "native_libraries": [], "nested_archives": [], "version_files_only": []}
    for j in inv["nested"]:
        if "skipped" in j:
            continue
        name = j["path"].rsplit("/", 1)[-1]
        if not j["pom_properties"]:
            out["no_maven_metadata"].append(name)
            if j["version_files"]:
                out["version_files_only"].append(name)
        coords = {(p["groupId"], p["artifactId"]) for p in j["pom_properties"]}
        if len(coords) > 1:
            out["multiple_components"].append({"jar": name, "components": sorted(
                f"{p['groupId']}:{p['artifactId']}@{p['version']}" for p in j["pom_properties"])})
        if j["relocated_packages_total"]:
            out["relocated_packages"].append({"jar": name, "count": j["relocated_packages_total"],
                                              "sample": j["relocated_packages"][:5]})
        if j["native_files"]:
            out["native_libraries"].append({"jar": name, "files": j["native_files"][:20],
                                            "total": len(j["native_files"])})
        if j["nested_archives"]:
            out["nested_archives"].append({"jar": name, "archives": j["nested_archives"][:20]})
    return out


JAR_NAME_RE = re.compile(r"^(?P<a>.+?)-(?P<v>\d[^/]*?)\.(jar|war|zip)$")


def split_jar_name(name: str) -> tuple[str, str | None]:
    m = JAR_NAME_RE.match(name)
    return (m.group("a"), m.group("v")) if m else (name.rsplit(".", 1)[0], None)


def sbom_coverage(inv: dict, sbom: dict) -> dict:
    """Match each nested jar to SBOM packages by Maven coordinates or by (name, version).

    SBOM entries locate packages only at the outer archive, so the match is by identity.
    `not_matched` jars are SBOM blind spots unless another identity covers them.
    """
    by_nv = set()
    for p in sbom.get("packages", []):
        by_nv.add((p.get("name"), p.get("versionInfo")))
    matched, not_matched, embedded_missing = [], [], []
    for j in inv["nested"]:
        name = j["path"].rsplit("/", 1)[-1]
        art, ver = split_jar_name(name)
        poms = j.get("pom_properties", [])
        hit = (art, ver) in by_nv or any((p["artifactId"], p["version"]) in by_nv for p in poms)
        (matched if hit else not_matched).append(name)
        for p in poms:
            if (p["artifactId"], p["version"]) not in by_nv:
                embedded_missing.append(f"{name}: {p['groupId']}:{p['artifactId']}@{p['version']}")
    return {"nested_jars": len(inv["nested"]), "sbom_packages": len(sbom.get("packages", [])),
            "matched": len(matched), "not_matched": sorted(not_matched),
            "embedded_components_not_in_sbom": sorted(embedded_missing)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("archive")
    ap.add_argument("--out", required=True)
    ap.add_argument("--sbom")
    a = ap.parse_args(argv)
    inv = inventory(a.archive)
    inv["coverage"] = classify(inv)
    if a.sbom:
        opener = gzip.open if a.sbom.endswith(".gz") else open
        with opener(a.sbom, "rt") as f:
            inv["sbom_coverage"] = sbom_coverage(inv, json.load(f))
    with open(a.out, "w") as f:
        json.dump(inv, f, indent=1, sort_keys=True)
    c = inv["coverage"]
    print(f"nested {len(inv['nested'])}; no maven metadata {len(c['no_maven_metadata'])}; "
          f"multiple components {len(c['multiple_components'])}; relocated {len(c['relocated_packages'])}; "
          f"native {len(c['native_libraries'])}; nested archives {len(c['nested_archives'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
