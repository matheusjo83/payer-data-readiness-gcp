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

Entry identity (A-26 phase 1; fail closed, checked before any content is read):
- a name that occurs more than once in an archive (the ZIP central directory allows it; Python's
  `getinfo` would silently return the last one) refuses the whole inventory, whether or not the
  duplicates' recorded CRC and size agree;
- two different raw names that resolve to the same path (backslashes, `.` or empty segments, a
  leading `/`, Unicode NFC/NFD forms) are ambiguous and refuse the inventory;
- names with `..` segments, NUL bytes or a drive prefix have no safe identity and refuse it;
- names that differ only by case are distinct entries inside a ZIP/JAR, and the JVM reads them
  case-sensitively from the archive; extracted to a case-insensitive file system (default on Windows and
  macOS, or an exploded WAR) one silently replaces the other. They are recorded
  (`case_only_collisions`); a collision involving a component-relevant name (nested archive, Maven or
  version metadata, manifest, native library) makes the inventory incomplete; `--strict` refuses any;
- a nested archive that opens but whose entries cannot be read consistently (a local header name that
  differs from the central directory, a bad CRC in an entry that is read) refuses the inventory; one
  that is not a ZIP at all is recorded as skipped. In the outer archive both errors propagate.
The check applies to the outer archive and to every nested archive that is opened.

Completeness (A-26 phase 1.2). Every result carries `completeness`:
- `complete`: nothing in the declared scope was skipped and every component found has an identity;
- `incomplete`: structured `reasons` (code, archive, detail) name what was skipped or not identified;
  an unidentified component is reported as present with unknown identity, never as absent;
- `rejected`: identity could not be established; an exception is raised and the CLI writes no output
  (exit code 2).
`--strict` (for a future security approval) never returns `complete` with a gap: structural gaps (case
collisions, invalid, oversized or unopened nested archives, oversized metadata) are refused; identity
gaps leave the result `incomplete`.

Declared scope and CRC coverage: the inventory reads ZIP central directories, nested archives up to
MAX_DEPTH and small metadata entries. Python checks the CRC of every entry that is read (nested archives
and metadata); class files, native libraries and other entries are never read, so their CRC is **not**
checked. This is a static component inventory and a structural check, not an integrity verification
of the whole artifact (that is the artifact hash, recorded per nested archive).
"""
from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import sys
import unicodedata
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


class IdentityError(Exception):
    """An entry's identity cannot be established; the inventory is refused, never guessed."""


class StrictError(IdentityError):
    """Strict mode: a structural gap that would leave the inventory incomplete is refused."""


SCOPE = ("ZIP central directories of the outer archive and of nested archives up to MAX_DEPTH; "
         "pom.properties, MANIFEST.MF and *version*.properties entries up to MAX_SMALL_BYTES; "
         "CRC checked only for entries read; class files, native libraries and other entries not read")


def _relevant(name: str) -> bool:
    """Names that carry component identity; collisions among them affect the inventory."""
    n = name.rstrip("/")
    return (n.lower().endswith(ARCHIVE_SUFFIXES) or n.endswith("pom.properties") or n.endswith("MANIFEST.MF")
            or bool(VERSION_FILE_RE.search(n)) or bool(NATIVE_RE.search(n)))


def _resolved(name: str) -> str | None:
    """Path a name resolves to, or None when it has no safe identity."""
    if "\x00" in name or re.match(r"^[A-Za-z]:", name):
        return None
    parts = unicodedata.normalize("NFC", name.replace("\\", "/")).split("/")
    if ".." in parts:
        return None
    is_dir = name.endswith(("/", "\\"))
    kept = [x for x in parts if x not in ("", ".")]
    return "/".join(kept) + ("/" if is_dir and kept else "")


def check_identity(infos: list[zipfile.ZipInfo], path: str, strict: bool = False) -> dict:
    """Refuse duplicate, ambiguous or unsafe entry names; report case-only collisions.

    Uses central-directory metadata only (names, CRC, sizes); reads no entry content.
    """
    by_raw: dict[str, list[zipfile.ZipInfo]] = {}
    for i in infos:
        by_raw.setdefault(i.filename, []).append(i)
    dups = {n: v for n, v in by_raw.items() if len(v) > 1}
    if dups:
        detail = []
        for n, v in sorted(dups.items())[:10]:
            same = len({(i.CRC, i.file_size) for i in v}) == 1
            detail.append(f"{n!r} x{len(v)} ({'same' if same else 'divergent'} recorded crc/size)")
        raise IdentityError(f"{path}: {len(dups)} duplicate entry name(s): " + "; ".join(detail))
    unsafe = sorted(n for n in by_raw if _resolved(n) is None)
    if unsafe:
        raise IdentityError(f"{path}: {len(unsafe)} entry name(s) without a safe identity: "
                            + "; ".join(repr(n) for n in unsafe[:10]))
    by_res: dict[str, list[str]] = {}
    for n in by_raw:
        by_res.setdefault(_resolved(n), []).append(n)
    amb = {k: v for k, v in by_res.items() if len(v) > 1}
    if amb:
        raise IdentityError(f"{path}: {len(amb)} ambiguous path(s): " + "; ".join(
            f"{k!r} <- {sorted(v)!r}" for k, v in sorted(amb.items())[:10]))
    by_case: dict[str, list[str]] = {}
    for k in by_res:
        by_case.setdefault(k.casefold(), []).append(k)
    case = sorted(sorted(v) for v in by_case.values() if len(v) > 1)
    relevant = [g for g in case if any(_relevant(n) for n in g)]
    if strict and case:
        raise StrictError(f"{path}: {len(case)} case-only name collision(s) (strict): "
                          + "; ".join(repr(g) for g in case[:10]))
    return {"entries_checked": len(infos), "case_only_collisions": case[:50],
            "case_only_collisions_total": len(case), "case_only_collisions_component_relevant": relevant[:50],
            "case_only_collisions_component_relevant_total": len(relevant)}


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


def describe(zf: zipfile.ZipFile, budget: Budget, depth: int, path: str, strict: bool = False) -> dict:
    infos = zf.infolist()
    if len(infos) > MAX_ENTRIES:
        raise LimitError(f"{path}: {len(infos)} entries > {MAX_ENTRIES}")
    identity = check_identity(infos, path, strict)
    names = [i.filename for i in infos]
    poms, versions, natives, nested_names, over = [], [], [], [], []
    manifest = {}
    for i in infos:
        n = i.filename
        if n.endswith("/pom.properties") and n.startswith("META-INF/maven/"):
            t = _small(zf, i, budget)
            if t is None:
                over.append(n)
            else:
                p = _props(t)
                poms.append({"groupId": p.get("groupId"), "artifactId": p.get("artifactId"),
                             "version": p.get("version"), "path": n})
        elif n == "META-INF/MANIFEST.MF":
            t = _small(zf, i, budget)
            if t is None:
                over.append(n)
            manifest = _manifest(t) if t is not None else {}
        elif VERSION_FILE_RE.search(n) and not n.startswith("META-INF/maven/"):
            t = _small(zf, i, budget)
            if t is None:
                over.append(n)
            else:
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
        "identity": identity,
        "metadata_over_size_limit": over,
    }


def inventory(archive: str, budget: Budget | None = None, strict: bool = False) -> dict:
    budget = budget or Budget()
    with zipfile.ZipFile(archive) as outer:
        top = describe(outer, budget, 0, PurePosixPath(archive).name, strict)
        nested = []
        if len(top["nested_archives"]) > MAX_NESTED:
            raise LimitError(f"{len(top['nested_archives'])} nested archives > {MAX_NESTED}")
        # names are unique after check_identity, so this map cannot hide a duplicate
        infos = {i.filename: i for i in outer.infolist()}
        for name in top["nested_archives"]:
            info = infos[name]
            rec = {"path": name, "size": info.file_size,
                   "compression": "stored" if info.compress_type == zipfile.ZIP_STORED else "deflated"}
            if info.file_size > MAX_NESTED_BYTES:
                if strict:
                    raise StrictError(f"nested archive {name!r}: over the size limit (strict)")
                rec["skipped"] = "size limit"
                nested.append(rec)
                continue
            budget.take(info.file_size)
            data = outer.read(info)
            rec["sha256"] = hashlib.sha256(data).hexdigest()
            try:
                inner = zipfile.ZipFile(io.BytesIO(data))
            except zipfile.BadZipFile:
                # no central directory at all: recorded, not inventoried
                if strict:
                    raise StrictError(f"nested archive {name!r}: not a valid archive (strict)") from None
                rec["skipped"] = "not a zip"
                nested.append(rec)
                continue
            try:
                with inner:
                    d = describe(inner, budget, 1, name, strict)
            except IdentityError as e:
                raise type(e)(f"nested archive {name!r}: {e}") from None
            except zipfile.BadZipFile as e:
                # a readable zip whose entries cannot be read consistently (for example a local header
                # name that differs from the central directory, or a bad CRC): identity not established
                raise IdentityError(f"nested archive {name!r}: inconsistent entry: {e}") from None
            if MAX_DEPTH <= 1 or d["nested_archives"]:
                # this tool opens one level of nesting; deeper archives are listed, not opened
                d["nested_archives_not_opened"] = d["nested_archives"]
            rec.update({k: v for k, v in d.items() if k != "path"})
            nested.append(rec)
    inv = {"schema": SCHEMA, "archive": top, "nested": nested,
           "limits": {"max_entries": MAX_ENTRIES, "max_nested": MAX_NESTED,
                       "max_nested_bytes": MAX_NESTED_BYTES, "max_small_bytes": MAX_SMALL_BYTES,
                       "max_total_bytes": MAX_TOTAL_BYTES, "max_depth": MAX_DEPTH}}
    inv["completeness"] = completeness(inv)
    if strict:
        structural = [r for r in inv["completeness"]["reasons"] if r["code"] in STRUCTURAL]
        if structural:
            raise StrictError("strict: structural gap(s): " + "; ".join(
                f"{r['code']} in {r['archive']}" for r in structural[:10]))
    inv["completeness"]["mode"] = "strict" if strict else "default"
    return inv


STRUCTURAL = {"case_only_collision", "nested_not_a_zip", "nested_over_size_limit",
              "nested_archive_not_opened", "metadata_over_size_limit"}


def _has_identity(rec: dict, name: str) -> bool:
    m = rec.get("manifest", {})
    return bool(rec.get("pom_properties") or m.get("Implementation-Version") or m.get("Bundle-Version")
                or split_jar_name(name.rsplit("/", 1)[-1])[1])


def completeness(inv: dict) -> dict:
    """`complete` or `incomplete` with structured reasons (A-26 phase 1.2)."""
    reasons = []

    def add(code, archive, detail):
        reasons.append({"code": code, "archive": archive, "detail": detail})
    for rec in [inv["archive"], *inv["nested"]]:
        path = rec["path"]
        ident = rec.get("identity", {})
        for g in ident.get("case_only_collisions_component_relevant", []):
            add("case_only_collision", path, g)
        if rec.get("skipped") == "not a zip":
            add("nested_not_a_zip", path, "listed as an archive but has no readable central directory")
            continue
        if rec.get("skipped") == "size limit":
            add("nested_over_size_limit", path, f"{rec['size']} bytes > {MAX_NESTED_BYTES}")
            continue
        for n in rec.get("metadata_over_size_limit", []):
            add("metadata_over_size_limit", path, n)
        for n in rec.get("nested_archives_not_opened", []):
            add("nested_archive_not_opened", path, n)
        if rec is not inv["archive"] and not _has_identity(rec, path):
            add("component_identity_unknown", path, "no pom.properties, manifest version or file-name version")
        if rec.get("native_files"):
            add("native_library_identity_unknown", path, f"{len(rec['native_files'])} native file(s), not read")
        if rec.get("relocated_packages_total"):
            add("relocated_packages_identity_unknown", path, f"{rec['relocated_packages_total']} relocated package(s)")
    codes: dict[str, int] = {}
    for r in reasons:
        codes[r["code"]] = codes.get(r["code"], 0) + 1
    return {"status": "incomplete" if reasons else "complete", "scope": SCOPE,
            "reason_counts": dict(sorted(codes.items())), "reasons": reasons[:500], "reasons_total": len(reasons)}


def classify(inv: dict) -> dict:
    """Coverage classes for each nested jar (no judgement about vulnerability)."""
    out = {"no_maven_metadata": [], "multiple_components": [], "relocated_packages": [],
           "native_libraries": [], "nested_archives": [], "version_files_only": [],
           "case_only_collisions": [], "skipped_nested": []}
    for rec in [inv["archive"], *inv["nested"]]:
        ident = rec.get("identity", {})
        if ident.get("case_only_collisions_total"):
            out["case_only_collisions"].append({"archive": rec["path"], "groups": ident["case_only_collisions"][:20],
                                                "component_relevant": ident.get("case_only_collisions_component_relevant", [])[:20]})
    for j in inv["nested"]:
        if "skipped" in j:
            out["skipped_nested"].append({"jar": j["path"], "reason": j["skipped"]})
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
    ap.add_argument("--strict", action="store_true",
                    help="refuse structural gaps (case collisions, invalid/oversized/unopened nested archives)")
    a = ap.parse_args(argv)
    try:
        inv = inventory(a.archive, strict=a.strict)
    except (IdentityError, LimitError, zipfile.BadZipFile) as e:
        print(json.dumps({"completeness": "rejected", "error": type(e).__name__, "detail": str(e)[:500]}),
              file=sys.stderr)
        return 2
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
          f"native {len(c['native_libraries'])}; nested archives {len(c['nested_archives'])}; "
          f"case-only collisions {len(c['case_only_collisions'])}; skipped nested {len(c['skipped_nested'])}; "
          f"completeness {inv['completeness']['status']} {inv['completeness']['reason_counts']}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
