"""A-27 phase 1: publish the static Synthea compatibility, FHIR dependency and generator JRE study (doc 52).

    python3 -I tools/images/synthea_compat_evidence.py --inputs DIR --src DIR --jars DIR --release JAR \
        --out docs/evidence/a27-synthea-compat --staging DIR

Static only. Nothing here runs Java, a JAR, Gradle, Maven, a container, a build or a scanner. Every input is
read as data:
- `--src`: the Synthea source tree at tag v4.0.0 (commit `0185c09e`), read as text: imports, fully
  qualified references, configuration defaults and `build.gradle`;
- `--jars`: HAPI FHIR 6.1.0 and 8.10.3 and FHIR core 5.6.36 and 6.9.12 jars from Maven Central, verified
  against their published SHA-1, read as ZIP data: class tables and, for a few classes, the method table
  parsed from the class-file bytes (nothing is loaded);
- `--release`: the official `synthea-with-dependencies.jar` (v4.0.0), hashed whole and inventoried with
  `tools/images/archive_inventory.py` in default and strict modes (ZIP metadata and small metadata
  entries only; no extraction);
- `--inputs`: public documents fetched read-only (Maven POMs and metadata, Debian security tracker,
  changelog and archive versions for openjdk-21, Apache commons-text and FreeMarker release notes, GitHub
  Advisory Database queries) and `reused/`: byte-identical copies of the A-25 OpenJDK advisories and
  Adoptium record and of the A-24b advisory queries and HAPI POMs;
- the repository's historical generator SBOM and Grype scan (`docs/evidence/v0.3.0/images`, 2026-12-11),
  as historical-measured, not re-run.

Evidence classes, never mixed: `measured` (bytes read now), `historical-measured`, `documentary`,
`inferred`, `estimate`, `proposed`, `hypothesis`, `blocked`. No new scan exists: nothing here is a current
vulnerability count. Units are named on every count; counts with different units are never summed.
"""
from __future__ import annotations

import argparse
import collections
import datetime as dt
import gzip
import hashlib
import html
import json
import re
import struct
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.images import archive_inventory as AI  # noqa: E402
from tools.images.hapi_static_evidence import structured  # noqa: E402  (A-25 representation standard)

SCHEMA = "pdr.a27-synthea-compat/1.0"
HIST = ROOT / "docs/evidence/v0.3.0/images"
OLD = {"hapi": "6.1.0", "core": "5.6.36"}
NEW = {"hapi": "8.10.3", "core": "6.9.12"}
ADVISORIES = ("2026-10-20", "2026-10-21", "2026-10-24", "2026-11-17")
INSTALLED_JRE = "21.0.13.1+2-1~deb13u1"
# Files on the generation path of the upstream v3.10.0 configuration (FHIR R4 bulk export, US Core on by
# default, hospital and practitioner exports): read from synthea.properties, not proven by reachability.
ACTIVE = {"src/main/java/org/mitre/synthea/export/" + n for n in (
    "FhirR4.java", "HospitalExporterR4.java", "FhirPractitionerExporterR4.java", "Exporter.java", "ExportHelper.java",
    "ClinicalNoteExporter.java", "FhirR4PatientHome.java")}
SIGNATURES = {
    "ca/uhn/fhir/context/FhirContext": ["forR4", "forDstu3", "forDstu2", "newJsonParser", "getValidationSupport",
                                        "getResourceDefinition"],
    "ca/uhn/fhir/parser/IParser": ["setPrettyPrint", "encodeResourceToString", "parseResource"],
    "org/hl7/fhir/utilities/xhtml/XhtmlNode": ["<init>", "setValue"],
    "org/hl7/fhir/r4/hapi/ctx/HapiWorkerContext": ["<init>"],
    "org/hl7/fhir/r4/hapi/fluentpath/FhirPathR4": ["<init>", "evaluate"],
    "org/hl7/fhir/r4/utils/FHIRPathEngine|org/hl7/fhir/r4/fhirpath/FHIRPathEngine": ["<init>", "parse", "evaluate"],
}
OPERATIONAL = {"ca.uhn.fhir.parser.IParser": "serialization output (field order, narrative, numbers) is only "
                                            "decided by generating and comparing records (§13)"}


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _sha_file(p: Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _text(page: str) -> str:
    return html.unescape(re.sub(r"\s+", " ", re.sub(r"<[^>]+>", " | ", page)))


def _vt(v: str) -> tuple:
    return tuple(int(x) if x.isdigit() else 0 for x in re.split(r"[.\-]", v))


# --- baseline ---------------------------------------------------------------------------------------------

def gradle_dependencies(build_gradle: str) -> list[dict]:
    body = build_gradle[build_gradle.index("\ndependencies {"):]
    out = []
    for m in re.finditer(r"^\s*implementation\s+['\"]([\w.\-]+):([\w.\-]+):([\w.\-]+)['\"]", body, re.M):
        out.append({"group": m.group(1), "artifact": m.group(2), "version": m.group(3)})
    for m in re.finditer(r"implementation files\('([^']+)'\)", body):
        out.append({"file": m.group(1), "identity": "local file dependency, no Maven coordinate"})
    return out


def baseline(src: Path, release: Path) -> dict:
    bg = (src / "build.gradle").read_text()
    head = (src / ".git/HEAD").read_text().strip()
    with zipfile.ZipFile(release) as z:
        mf = z.read("META-INF/MANIFEST.MF").decode("utf-8", "replace")
        fm = z.read("freemarker/version.properties").decode()
        graal = {n.split("/")[2]: z.read(n).decode().strip() for n in z.namelist()
                 if re.fullmatch(r"META-INF/graalvm/[\w.]+/version", n)}
        icu = sorted({m.group(0) for n in z.namelist() for m in [re.search(r"com/ibm/icu/impl/data/icudt\d+[bl]", n)] if m})
        icu_entries = sum(1 for n in z.namelist() if n.startswith("com/ibm/icu/"))
        icu_pom = [n for n in z.namelist() if n.startswith("META-INF/maven/com.ibm.icu/")]
    sbom = json.load(gzip.open(HIST / "sbom/generator.spdx.json.gz", "rt"))
    jre = [{"name": p["name"], "version": p.get("versionInfo")} for p in sbom["packages"]
           if p.get("name", "").startswith("openjdk-21") or p.get("name") == "base-files"]
    deps = gradle_dependencies(bg)
    pick = {d["artifact"]: d["version"] for d in deps if "artifact" in d}
    return {
        "class": "measured (source tree, release jar) + historical-measured (2026-12-11 SBOM) + documentary",
        "synthea": {"tag": "v4.0.0", "commit": head, "build_gradle_sha256": _sha(bg.encode()),
                    "release_jar": {"name": release.name, "bytes": release.stat().st_size, "sha256": _sha_file(release),
                                    "pin": "equal to the Dockerfile pin and the upstream v3.10.0 script (whole-file hash recomputed now; closes A-24b identity D)",
                                    "manifest": {k: v for k, v in (l.split(": ", 1) for l in mf.splitlines() if ": " in l)
                                                 if k in ("Build-Version", "Build-Jdk", "Gradle-Version", "Created-By", "Build-Date")}}},
        "identities": [
            {"component": "HAPI FHIR (library)", "version": pick.get("hapi-fhir-base"), "how": "declared in build.gradle; pom.properties in the jar", "class": "measured"},
            {"component": "FHIR core (org.hl7.fhir.*)", "version": "5.6.36", "how": "transitive through HAPI 6.1.0 (fhir_core_version); pom.properties in the jar", "class": "measured"},
            {"component": "commons-text", "version": pick.get("commons-text"), "how": "direct in build.gradle; pom.properties in the jar", "class": "measured"},
            {"component": "FreeMarker", "version": re.search(r"^version=(.+)$", fm, re.M).group(1), "how": "freemarker/version.properties in the jar (no pom.properties)", "class": "measured"},
            {"component": "GraalVM polyglot and Truffle", "version": sorted(set(graal.values())), "how": "META-INF/graalvm/*/version in the jar; build.gradle", "class": "measured", "modules": sorted(graal)},
            {"component": "ICU4J, not shaded", "version": "ICU 69 (data directory " + ",".join(x.rsplit("/", 1)[1] for x in icu) + ")",
             "how": f"{icu_entries} entries under com/ibm/icu, {len(icu_pom)} pom.properties; version from the data directory name only",
             "class": "inferred", "note": "not listed by A-24b: no Maven metadata, so the historical scan could not match it"},
            {"component": "JRE of the generator image", "version": jre, "how": "historical SBOM of image ec612c6d (2026-12-11); installed by an unpinned `apt-get install openjdk-21-jre-headless` on the pipeline base (Debian 13)", "class": "historical-measured"},
        ],
        "declared_dependencies": deps,
        "not_changed": "baseline unchanged: upstream v3.10.0 pins this jar; nothing here alters it",
    }


# --- inventory --------------------------------------------------------------------------------------------

def inventory(release: Path) -> dict:
    inv = AI.inventory(str(release))
    try:
        strict = AI.inventory(str(release), strict=True)["completeness"]
    except AI.IdentityError as e:  # StrictError included
        strict = {"status": "rejected", "error": type(e).__name__, "detail": str(e)}
    a = inv["archive"]
    return {
        "class": "measured (ZIP metadata and small metadata entries of the release jar; archive_inventory, no extraction)",
        "tool": {"path": "tools/images/archive_inventory.py", "sha256": _sha((ROOT / "tools/images/archive_inventory.py").read_bytes()),
                 "note": "used unchanged; its versions are declared in docs/evidence/source-transitions.json"},
        "counts": {"entries": a["entries"], "classes": a["classes"], "pom_properties": len(a["pom_properties"]),
                   "native_files": len(a["native_files"]), "relocated_packages": a["relocated_packages_total"],
                   "nested_archives": len(a["nested_archives"]),
                   "case_only_collisions": a["identity"]["case_only_collisions_total"]},
        "completeness_default": inv["completeness"],
        "completeness_strict": strict,
        "native_files": a["native_files"],
        "nested": [{k: n[k] for k in ("path", "entries", "classes", "sha256", "size")} for n in inv["nested"]],
        "meaning": "complete/incomplete describe the declared inventory scope only; neither is a security result",
    }


# --- API compatibility ------------------------------------------------------------------------------------

def class_table(jars: Path, ver: dict) -> dict[str, str]:
    out = {}
    for j in sorted(jars.glob("*.jar")):
        if j.stem.rsplit("-", 1)[1] not in (ver["hapi"], ver["core"]):
            continue
        with zipfile.ZipFile(j) as z:
            for n in z.namelist():
                if n.endswith(".class"):
                    out[n[:-6].replace("/", ".").replace("$", ".")] = j.name
    return out


def method_table(data: bytes) -> list[tuple[str, str, int]]:
    """Public and other methods of a class file: (name, descriptor, access flags). Parses bytes only."""
    i, n = 10, struct.unpack(">H", data[8:10])[0]
    cp: list = [None] * n
    k = 1
    while k < n:
        t = data[i]
        if t == 1:
            ln = struct.unpack(">H", data[i + 1:i + 3])[0]
            cp[k] = data[i + 3:i + 3 + ln].decode("utf-8", "replace")
            i += 3 + ln
        elif t in (3, 4):
            i += 5
        elif t in (5, 6):
            i += 9
            k += 1
        elif t in (7, 8, 16, 19, 20):
            i += 3
        elif t in (9, 10, 11, 12, 17, 18):
            i += 5
        elif t == 15:
            i += 4
        else:
            raise ValueError(f"constant pool tag {t}")
        k += 1
    i += 6
    i += 2 + 2 * struct.unpack(">H", data[i:i + 2])[0]
    out: list = []
    for _ in range(2):  # fields, then methods
        out = []
        cnt = struct.unpack(">H", data[i:i + 2])[0]
        i += 2
        for _ in range(cnt):
            acc, ni, di, ac = struct.unpack(">HHHH", data[i:i + 8])
            i += 8
            for _ in range(ac):
                i += 6 + struct.unpack(">I", data[i + 2:i + 6])[0]
            out.append((cp[ni], cp[di], acc))
    return out


def signatures(jars: Path) -> dict:
    res = {}
    for key, names in SIGNATURES.items():
        row = {}
        for label, ver in (("old", OLD), ("new", NEW)):
            for j in sorted(jars.glob("*.jar")):
                if j.stem.rsplit("-", 1)[1] not in (ver["hapi"], ver["core"]):
                    continue
                with zipfile.ZipFile(j) as z:
                    for p in key.split("|"):
                        if p + ".class" in z.namelist():
                            ms = method_table(z.read(p + ".class"))
                            row[label] = {"jar": j.name, "class": p, "methods": {
                                m: sorted({d for (mn, d, a) in ms if mn == m and a & 1}) for m in names}}
        o, w = row.get("old", {}).get("methods", {}), row.get("new", {}).get("methods", {})
        removed = {m: sorted(set(o.get(m, [])) - set(w.get(m, []))) for m in names}
        res[key] = {"old_class": row.get("old", {}).get("class"), "new_class": row.get("new", {}).get("class"),
                    "removed_descriptors": {m: v for m, v in removed.items() if v},
                    "unchanged": not any(removed.values()) and row.get("old", {}).get("class") == row.get("new", {}).get("class")}
    return res


def api_matrix(src: Path, jars: Path) -> dict:
    old, new = class_table(jars, OLD), class_table(jars, NEW)
    sig = signatures(jars)
    checked = {k.split("|")[0].replace("/", "."): v for k, v in sig.items()}
    uses: dict[str, set] = collections.defaultdict(set)
    wild: dict[str, set] = collections.defaultdict(set)
    for f in sorted(src.rglob("*.java")):
        rel, t = f.relative_to(src).as_posix(), f.read_text()
        for m in re.finditer(r"^import (static )?((?:ca\.uhn\.fhir|org\.hl7\.fhir)[\w.]*?)(\.\*)?;", t, re.M):
            name = m.group(2).rsplit(".", 1)[0] if m.group(1) else m.group(2)
            (wild if m.group(3) else uses)[name].add(rel)
        for m in re.finditer(r"\b((?:ca\.uhn\.fhir|org\.hl7\.fhir)(?:\.[a-z0-9_]+)+(?:\.[A-Z]\w*)+)", t):
            uses[m.group(1)].add(rel)

    def look(tbl, name):
        n = name
        while n not in tbl:
            head, _, tail = n.rpartition(".")
            if not head or not head.rpartition(".")[2][:1].isupper():
                return None
            n = head
        return tbl[n]

    rows = []
    for name, files in sorted(uses.items()):
        o, w = look(old, name), look(new, name)
        moved = None
        if o and not w:
            simple = name.rsplit(".", 1)[1]
            moved = sorted(k for k in new if k.endswith("." + simple) and k.split(".")[:4] == name.split(".")[:4])[:3]
        active = bool(files & ACTIVE)
        if name in checked:
            cls = "documentally compatible" if checked[name]["unchanged"] else "incompatible"
        elif o and w:
            cls = "potentially compatible"
        elif o and not w:
            cls = "incompatible"
        else:
            cls = "unknown"
        if name in OPERATIONAL:
            cls = "dependent on operational validation"
        rows.append({"api": name, "files": sorted(files), "on_generation_path": active,
                     "scope": "main" if any(f.startswith("src/main/") for f in files) else "test only",
                     "module_old": o, "module_new": w, "moved_to": moved or None, "classification": cls,
                     "signature_check": checked.get(name), "operational_note": OPERATIONAL.get(name)})
    for name, files in sorted(wild.items()):
        p = name + "."
        o, w = any(k.startswith(p) for k in old), any(k.startswith(p) for k in new)
        rows.append({"api": name + ".*", "files": sorted(files), "on_generation_path": bool(files & ACTIVE),
                     "scope": "main" if any(f.startswith("src/main/") for f in files) else "test only",
                     "module_old": o, "module_new": w, "moved_to": None,
                     "classification": "potentially compatible" if o and w else "unknown"})
    counts = collections.Counter(r["classification"] for r in rows)
    by_scope = collections.Counter((r["scope"], r["classification"]) for r in rows)
    on_path = collections.Counter(r["classification"] for r in rows if r["on_generation_path"])
    dynamic = []
    for f in sorted(src.rglob("*.java")):
        t = f.read_text()
        for kind, pat in (("Class.forName", r"Class\.forName\("), ("ServiceLoader", r"ServiceLoader\.load\("),
                          ("reflection", r"\.getDeclared(Field|Method)s?\(|\.getMethod\(")):
            n = len(re.findall(pat, t))
            if n:
                dynamic.append({"file": f.relative_to(src).as_posix(), "kind": kind, "occurrences": n})
    return {
        "class": "measured (class tables and method tables read from jars) + inferred (generation path from configuration)",
        "versions": {"current": OLD, "candidate": NEW},
        "counts": dict(sorted(counts.items())), "apis": len(rows),
        "counts_by_scope": [{"scope": k[0], "classification": k[1], "apis": v} for k, v in sorted(by_scope.items())],
        "counts_on_generation_path": dict(sorted(on_path.items())),
        "rows": rows, "signatures": sig,
        "dynamic_references": dynamic,
        "coverage_limits": ["Class.forName, ServiceLoader and reflection resolve names at run time: listed, not resolved",
                            "member-level checks cover the classes in `signatures` only; model classes are checked for presence",
                            "presence and signatures do not prove behaviour; no compilation was run"],
    }


# --- FHIR core and HAPI lines -----------------------------------------------------------------------------

def _prop(pom: str, key: str) -> str | None:
    m = re.search(rf"<{re.escape(key)}>([^<]+)</", pom)
    return m.group(1) if m else None


def fhir_lines(inputs: Path) -> dict:
    hapi = {}
    for p in sorted(list(inputs.glob("hapi-[0-9]*.pom")) + list((inputs / "reused").glob("hapi-[0-9]*.pom"))):
        v = p.stem.split("-", 1)[1]
        t = p.read_text()
        hapi[v] = {"fhir_core": _prop(t, "fhir_core_version"), "commons_text": _prop(t, "commons_text_version"),
                   "java": _prop(t, "maven.compiler.release") or _prop(t, "maven.compiler.source")}
    core = {}
    for p in sorted(inputs.glob("core-[0-9]*.pom")):
        v = p.stem.split("-", 1)[1]
        t = p.read_text()
        r4 = (inputs / f"core-r4-{v}.pom").read_text()
        core[v] = {"built_against_hapi_fhir_base": _prop(t, "hapi_fhir_version"),
                   "java": _prop(t, "maven.compiler.release"),
                   "r4_module_depends_on_hapi_fhir_base": "<artifactId>hapi-fhir-base</artifactId>" in r4}
    meta = (inputs / "hapi-maven-metadata.xml").read_text()
    vers = sorted(set(re.findall(r"<version>([\d.]+)</version>", meta)), key=_vt)
    latest_minor = {}
    for v in vers:
        latest_minor[".".join(v.split(".")[:2])] = v
    need = (6, 9, 10)
    first = next((v for v in sorted(hapi, key=_vt) if hapi[v]["fhir_core"] and _vt(hapi[v]["fhir_core"]) >= need), None)
    return {
        "class": "documentary (Maven Central POMs and metadata at the query time)",
        "hapi_releases": hapi, "core_releases": core,
        "hapi_latest_patch_per_minor": {k: v for k, v in latest_minor.items() if k.split(".")[0] in ("6", "7", "8", "9")},
        "fixes_needed": {"fhir_core": ">= 6.9.10 (CVE-2026-55471; also 6.9.0, 6.9.4 for the other Critical advisories)"},
        "first_hapi_with_sufficient_core": first,
        "findings": [
            "no HAPI 6.x or 7.x release ships FHIR core >= 6.9.0 (latest 7.6.1 uses 6.4.0; 6.10.5 uses 6.1.2.2)",
            "the Critical FHIR core advisories have one fixed line each (6.9.x); no 5.6.x backport is listed",
            "FHIR core 6.9.10 and 6.9.12 are built against hapi-fhir-base 8.4.0 and 8.10.0 and Java 17, and their r4 and utilities modules depend on hapi-fhir-base: under HAPI 6.1.0 the build would either resolve hapi-fhir-base to 8.x (no longer HAPI 6.1) or force 6.1.0 under classes compiled for 8.x (unsupported mix)",
            "HAPI 8.10.0 uses core 6.9.4.1 (< 6.9.10); 8.10.1, 8.10.2, 8.10.3 and 8.12.1 use 6.9.12",
        ],
        "not_this_artifact": "HAPI here is the library inside the generator; ADR 0017 concerns the HAPI FHIR Server (HAPI 9) and does not apply",
    }


# --- vulnerabilities --------------------------------------------------------------------------------------

CANDIDATE = {"org.hl7.fhir.": "6.9.12", "commons-text": "1.10.0", "freemarker": "2.3.35"}


def _candidate_version(name: str) -> str | None:
    for k, v in CANDIDATE.items():
        if name.startswith(k) or name == k:
            return v
    return None


def vulnerabilities(inputs: Path) -> dict:
    g = json.load(gzip.open(HIST / "scan/generator.grype.json.gz", "rt"))
    pairs: dict = {}
    occ = collections.Counter()
    for m in g["matches"]:
        a, v = m["artifact"], m["vulnerability"]
        if a["type"] == "deb" or v["severity"] not in ("Critical", "High"):
            continue
        occ[v["severity"]] += 1
        fix = (v.get("fix") or {}).get("versions") or []
        key = (v["id"], a["name"], a["version"])
        cand = _candidate_version(a["name"])
        if cand and fix:
            action = "addressed by the candidate version line" if min(_vt(f) for f in fix) <= _vt(cand) else "not addressed by the candidate version"
        elif fix:
            action = "needs its own version decision (outside HAPI/FHIR core/commons-text/FreeMarker)"
        else:
            action = "no fix version in the scan data"
        pairs[key] = {"advisory": v["id"], "component": a["name"], "version": a["version"],
                      "severity_scanner": v["severity"], "fixed_in": fix, "candidate_version": cand,
                      "action": action}
    rows = sorted(pairs.values(), key=lambda r: (r["severity_scanner"], r["component"], r["advisory"]))
    rows.append({"advisory": "GHSA-27j2-h3m2-8237", "cve": "CVE-2026-84939", "component": "freemarker", "version": "2.3.31",
                 "severity_scanner": "not matched (no pom.properties)", "severity_advisory": "critical",
                 "fixed_in": ["2.3.35"], "candidate_version": "2.3.35", "action": "addressed by the candidate version line",
                 "source": "A-24b static finding (doc 49 §3); version measured from freemarker/version.properties"})
    a24b = json.loads((inputs / "reused/a24b-ghsa-queries.json").read_text())
    extra = {}
    for p in sorted(inputs.glob("ghsa-*.json")):
        extra[p.stem[5:]] = [{"ghsa": x["ghsa_id"], "severity": x["severity"], "cve": x.get("cve_id")} for x in json.loads(p.read_text())]
    crit = [r for r in rows if r["severity_scanner"] == "Critical" or r.get("severity_advisory") == "critical"]
    high = [r for r in rows if r["severity_scanner"] == "High"]
    return {
        "class": "historical-measured (Grype 0.122.1, DB of 2026-12-11, not re-run) + documentary (advisory database queries) + static finding",
        "units": {"occurrences_by_severity_historical": dict(occ),
                  "critical_pairs": len(crit), "critical_advisories": len({r["advisory"] for r in crit}),
                  "high_pairs": len(high), "high_advisories": len({r["advisory"] for r in high}),
                  "note": "pairs are advisory/component; occurrences are scanner matches; never summed together"},
        "kev": "0 for every advisory in scope at the A-24b query (2026-12-15); not re-queried",
        "pairs": rows,
        "candidate_summary": [{"severity": s, "action": a, "pairs": n} for (s, a), n in sorted(collections.Counter(
            (("Critical" if r in crit else "High"), r["action"]) for r in rows).items())],
        "advisory_queries": {"a24b": {"queried_at": a24b["queried_at"], "coordinates": len(a24b["results"]),
                                      "fixed_lines_without_advisory": {k: len(v) for k, v in a24b["results"].items()
                                                                       if k.split("@")[1] in ("1.10.0", "2.3.35")}},
                             "a27": {"queried_at": (inputs / "ghsa-a27-queried_at.txt").read_text().strip(), "results": extra}},
        "limits": ["documentary: an advisory database without a record is not a clean scan",
                   "High findings outside HAPI/FHIR core/commons-text/FreeMarker need their own version decision; they do not block the Critical gate but are reported",
                   "Gradle resolves transitive versions to the highest requested; the effective versions are known only after a locked dependency graph (phase 2)"],
    }


# --- generator JRE ----------------------------------------------------------------------------------------

def _rows(page: str):
    for tr in re.findall(r"<tr[^>]*>(.*?)</tr>", page, re.S):
        cells = [re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", c))).strip()
                 for c in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", tr, re.S)]
        yield cells


def openjdk_rows(page: str) -> tuple[list[dict], list[str]]:
    jdk, _, jfx = page.partition("OpenJFX Risk matrix")
    header, out = None, []
    for r in _rows(jdk):
        if "CVE ID" in r:
            header = r
        elif r and r[0].startswith("CVE-"):
            vers = [h for h in (header or []) if re.fullmatch(r"\d+", h)]
            marks = r[-len(vers):] if vers else []
            aff = {v: "•" in m for v, m in zip(vers, marks)}
            num = re.match(r"(\d+\.\d)", r[2]) if len(r) > 2 else None
            out.append({"cve": r[0], "component": r[1], "cvss": float(num.group(1)) if num else None,
                        "affects_21": aff.get("21")})
    jfx_cves = sorted(set(re.findall(r"CVE-\d{4}-\d+", jfx.split("Advice to users")[0]))) if jfx else []
    return out, jfx_cves


def runtime_java(inputs: Path) -> dict:
    chg = (inputs / "debian-openjdk-21-changelog.txt").read_text()
    first = chg.splitlines()[0]
    in_chg = set(re.findall(r"CVE-\d{4}-\d+", chg))
    trk = _text((inputs / "debian-tracker-openjdk-21.html").read_text())
    resolved = set(re.findall(r"CVE-\d{4}-\d+", trk.partition("Resolved issues")[2]))
    tracker_fixed = {}
    for p in inputs.glob("debian-tracker-CVE-*.html"):
        t = _text(p.read_text())
        part = t.split("openjdk-21", 1)[1] if "openjdk-21" in t else ""
        m = re.search(r"trixie \(security\) \| \| ([^ |]+) \| \| fixed", part)
        if m:
            tracker_fixed[p.stem.replace("debian-tracker-", "")] = m.group(1)
    rows = []
    for d in ADVISORIES:
        jdk, jfx = openjdk_rows((inputs / f"reused/openjdk-advisory-{d}.html").read_text())
        for r in jdk:
            r["advisory"] = d
            if r["affects_21"] is False:
                r["status"] = "not applicable: Java 21 not marked in the advisory risk matrix"
            elif r["cve"] in in_chg:
                r["status"] = "fix named in the Debian changelog of the installed build lineage"
            elif tracker_fixed.get(r["cve"]) == INSTALLED_JRE:
                r["status"] = "Debian tracker names the installed version as fixed; not named in the changelog"
            elif r["cve"] in resolved:
                r["status"] = "not proven: tracker lists it as resolved, fixed version for trixie-security not read"
            else:
                r["status"] = "not proven"
            rows.append(r)
        rows += [{"cve": c, "advisory": d, "component": "OpenJFX",
                  "status": "not applicable: OpenJFX is not part of openjdk-21-jre-headless"} for c in jfx]
    madison = (inputs / "debian-madison-openjdk-21.txt").read_text()
    adopt = json.loads((inputs / "reused/adoptium-21.0.13.1.json").read_text())
    jre_bin = [b for b in adopt.get("binaries", []) if b.get("image_type") == "jre" and b.get("os") == "linux"
               and b.get("architecture") == "x64"]
    return {
        "class": "historical-measured (installed package) + documentary (OpenJDK advisories, Debian changelog and tracker, Adoptium API)",
        "installed": {"package": "openjdk-21-jre-headless", "version": INSTALLED_JRE, "distribution": "Debian 13 (trixie-security)",
                      "changelog_head": first, "source": "historical SBOM of the generator image (2026-12-11)"},
        "archive_versions": [l.strip() for l in madison.splitlines() if "| source" in l],
        "counts": dict(collections.Counter(r["status"] for r in rows)),
        "cves": rows,
        "temurin_alternative": {"release": "jdk-21.0.13.1+2", "jre_linux_x64": {k: jre_bin[0]["package"][k] for k in ("name", "checksum", "size")} if jre_bin else None,
                                "signature_published": bool(jre_bin and jre_bin[0]["package"].get("signature_link")),
                                "patch_evidence": "not proven: no per-CVE mapping read for this build (A-25 §4.1); version order alone is not accepted"},
        "limits": ["advisories through 2026-11-17 (A-25 query of 2026-12-15); later advisories not read",
                   "a changelog naming a CVE documents the maintainer's claim for that build lineage, not a test of the binary",
                   "the Dockerfile installs the package without a version pin: a rebuild may install a different build"],
    }


# --- decisions (documentary and proposed) -----------------------------------------------------------------

ALTERNATIVES = [
    {"id": "A", "name": "selective FHIR core update, HAPI 6.1.0 kept",
     "verdict": "not viable [documentary]",
     "why": "core >= 6.9.10 is built against hapi-fhir-base 8.x and Java 17; keeping HAPI 6.1.0 means an unsupported mix or a silent move of hapi-fhir-base to 8.x; no 5.6.x backport of the Critical fixes exists",
     "covers": "would remove the FHIR core advisories only if the mix worked [hypothesis]"},
    {"id": "B", "name": "smallest sufficient HAPI: 8.10.x (8.10.1 minimum; 8.10.3 latest patch)",
     "verdict": "main candidate [proposed]",
     "why": "first HAPI line with core 6.9.12; same core as 8.12.1; Java 17 (build JDK 17 as today); 359 of 362 referenced classes present, active-path signatures unchanged; one Flexporter import change",
     "covers": "all 6 known Critical advisories with commons-text >= 1.10.0 and FreeMarker >= 2.3.35 [documentary]"},
    {"id": "C", "name": "full move to the latest 8.x (8.12.1)",
     "verdict": "contingency [proposed]",
     "why": "same core 6.9.12 as B; more distance from 6.1 with no extra Critical removed; useful if 8.10.x shows a defect or loses support",
     "covers": "same as B [documentary]"},
    {"id": "D", "name": "minimal Synthea source changes",
     "verdict": "needed inside B or C, limited to one Flexporter file [documentary]",
     "why": "FHIRPathEngine and ExpressionNode moved to org.hl7.fhir.r4.fhirpath; the file must compile even though Flexporter is not on the generation path",
     "covers": "build only; no security effect by itself"},
]
MATRIX_COLUMNS = ["criterion", "A", "B (8.10.x)", "C (8.12.1)", "D"]
MATRIX = [
    ["known Critical coverage", "unproven mix [hypothesis]", "6/6 advisories [documentary]", "6/6 [documentary]", "none alone"],
    ["documentary compatibility", "incompatible coupling", "359/362 classes; 1 file to change [measured]", "not measured (expected as B) [hypothesis]", "1 file, imports only [measured]"],
    ["deviation from upstream", "small on paper, unsupported", "dependency versions + 1 import", "larger version jump", "source patch recorded"],
    ["code change", "unknown", "1 file (Flexporter)", "1 file or more [hypothesis]", "is the change"],
    ["semantic risk", "high (mixed binaries)", "medium: serializer and narrative changes 6.1 -> 8.10 [hypothesis]", "medium to high [hypothesis]", "none on the generation path"],
    ["reproducibility", "poor", "locked Gradle graph achievable [estimate]", "same [estimate]", "n/a"],
    ["build complexity", "high", "medium", "medium", "low"],
    ["future maintenance", "unsupported", "patch line of 8.10 [documentary]", "current 8.x line", "rebase per release"],
    ["portability AWS/GCP/Azure", "neutral", "neutral", "neutral", "neutral"],
    ["effort", "n/a", "medium [estimate]", "medium to high [estimate]", "low [estimate]"],
    ["reversibility", "n/a", "high: baseline jar kept", "high", "high"],
    ["missing evidence", "n/a", "compilation, scan, record comparison [blocked]", "same [blocked]", "compilation [blocked]"],
]
CODE_CHANGES = [
    {"file": "src/main/java/org/mitre/synthea/export/flexporter/CustomFHIRPathResourceGeneratorR4.java",
     "apis": ["org.hl7.fhir.r4.utils.FHIRPathEngine", "org.hl7.fhir.r4.model.ExpressionNode", "org.hl7.fhir.r4.model.ExpressionNode.Kind"],
     "reason": "classes moved to org.hl7.fhir.r4.fhirpath in core 6.9.x (measured in the class tables)",
     "alternatives_without_code": "none that compiles: excluding Flexporter from the build is itself a source change",
     "complexity": "low: import lines; method names and arities unchanged, types moved [measured]",
     "semantic_impact": "none on the generation path (Flexporter runs only with mapping files)",
     "equivalence_impact": "none expected [hypothesis]",
     "regression": "compile; Flexporter unit tests of Synthea (not run here)",
     "needs_human_authorization": True},
]
FREEMARKER_TEXT = {
    "class": "documentary (Apache release notes) + measured (Synthea source)",
    "versions": {"historical": "2.3.31", "minimum_fixed": "2.3.35", "latest": "2.3.35"},
    "use": "ClinicalNoteExporter and CCDAExporter; ClinicalNoteExporter is on the generation path (FhirR4 with US Core, default on) and its text goes into the exported records",
    "configuration": "incompatible_improvements 2.3.26; DefaultObjectWrapper(2.3.26, exposeFields=true); api built-in enabled; templates from the class loader (ClassTemplateLoader)",
    "changes": ["2.3.32: c_format default changes only with incompatible_improvements >= 2.3.32 (Synthea pins 2.3.26)",
                "2.3.33: Java 8 minimum; DefaultObjectWrapper creates GenericObjectModel instead of StringModel regardless of incompatible_improvements [possible output effect]",
                "2.3.34: #sep fix gated by incompatible_improvements",
                "2.3.35: ClassTemplateLoader rejects backing out of the base directory (the advisory fix); freemarker.debug removed"],
    "risk": "low to medium: note text could change through the object wrapper; decided only by record comparison [hypothesis]",
    "commons_text": {"historical": "1.9", "minimum_fixed": "1.10.0", "latest": "1.15.0",
                     "use": "WordUtils.capitalize in TextExporter and SymptomTextExporter only (both disabled in the upstream configuration); StringSubstitutor, the vulnerable class, is not used by Synthea source",
                     "changes": "1.10.0 release notes list no WordUtils change; later WordUtils changes (locale-independent lower casing, surrogate pairs) are outside the minimum version",
                     "note": "HAPI 8.10.x itself manages commons-text 1.10.0"},
}
GRAAL_UNKNOWN = [
    {"component": "GraalVM polyglot, Truffle, js, regex 25.0.1", "identity": "confirmed (version files)", "use": "Flexporter JavaScript and Graphviz fallback; not the generation path",
     "advisories": "none in the GitHub database for the modules queried; Oracle CPU products named 'GraalVM for JDK' not mapped to these Maven artifacts", "status": "dependent on later verification", "latest": "25.6.5.1 on Maven Central"},
    {"component": "GraalVM shadowed icu4j and xz (org.graalvm.shadowed)", "identity": "inferred (shipped with GraalVM 25.0.1; no own version file)", "status": "dependent on later verification"},
    {"component": "libtruffleattach native libraries (5 platforms)", "identity": "inferred (Truffle 25.0.1)", "status": "dependent on later verification", "note": "native files not read"},
    {"component": "ICU4J (com.ibm.icu, not shaded)", "identity": "inferred: ICU 69 from the data directory name", "status": "dependent on later verification",
     "advisories": "none for com.ibm.icu:icu4j 69.1 in the GitHub database (query of this phase); latest 79.1", "note": "new blind spot, not in A-24b"},
    {"component": "json-path 2.7.0, json-smart 2.4.7", "identity": "confirmed (build.gradle; scanner matched json-smart)", "status": "identity confirmed; json-smart High needs a version decision"},
    {"component": "CQL engine 2.0.0 and cqframework 2.1.0", "identity": "confirmed (build.gradle)", "use": "ExpressionProcessor (module expressions)", "status": "no advisory found [documentary]"},
    {"component": "OkHttp 4.10.0, Kotlin stdlib, okio", "identity": "OkHttp confirmed; Kotlin 1.6.20 and okio 3.0.0 inferred", "use": "RandomCodeGenerator terminology client (off by default)", "status": "dependent on later verification"},
    {"component": "SimulationCoreLibrary_v1.5_slim.jar", "identity": "unknown (local file dependency, no Maven coordinate)", "use": "physiology (off in the default configuration)", "status": "unknown identity: blocks a complete inventory"},
    {"component": "export/cms_uat_map.zip, export/cms_uat_provider_map.zip", "identity": "not applicable: data archives with no class or native file (measured)", "status": "not applicable, with justification"},
    {"component": "com.ctc.wstx.shaded.msv, com.google.thirdparty.publicsuffix", "identity": "inferred (shaded inside Woodstox and Guava, whose versions are known)", "status": "identity inferred"},
]
SUPPLY_CHAIN = [
    "source at commit 0185c09e (tag v4.0.0), not the release jar's a07a6555",
    "dependencies pinned by version and SHA-256: Gradle dependency locking plus verification-metadata.xml",
    "Gradle wrapper 9.2.1 with distributionSha256Sum (absent today); plugins pinned",
    "toolchain: JDK 17 image pinned by digest; no download during the build (SG0 acquisition first)",
    "repositories: Maven Central only; the snapshot repository removed from the build",
    "resolution reproducible: locked graph committed; no dynamic or snapshot versions",
    "hermetic build: network off after SG0; two independent builds with equal jar SHA-256",
    "inventory: SBOM plus archive_inventory --strict plus the Gradle graph; unknown components named",
    "provenance record and licence inventory of the built jar",
    "SG0 acquisition, SG1 static inspection before the build, SG2 build authorization, SG3 image as data and scan, SG4 signed authorization (needs SIGN.R), SG5 before any run (needs SIGN.3)",
    "build, scan and execution are separate authorizations; zero Critical and zero KEV, no exception",
]
REGRESSION = {
    "reference": {"files": 24, "records": 609078, "seed": 42, "clinician_seed": 42, "population": 500,
                  "reference_and_end_date": "20260928", "location": "Texas/Austin",
                  "normalizations": "only those already authorized (record order; canonical JSON key order, doc 49 §9)"},
    "comparisons": ["file identity and count", "records per file", "multiset of raw records", "canonical content",
                    "duplicates", "referential integrity", "patient identity", "FHIR resource types and cardinality",
                    "terminologies and clinical codes", "dates", "references between resources", "serialization semantics",
                    "relevant distributions", "ingestion and downstream processing", "A-23 matrix results"],
    "repetitions": "two independent builds and two independent generations per build, when authorized",
    "order": "record-order differences are not divergence; any content difference goes to the owner",
    "classes": ["equal", "equal modulo serialization (owner acceptance)", "divergent", "inconclusive"],
    "status": "not executed; no equivalence declared",
}
RECOMMENDATION = {
    "main": "B: rebuild of tag 0185c09e with HAPI 8.10.x (8.10.3) aligned on every hapi-fhir-* module (FHIR core 6.9.12), commons-text >= 1.10.0, FreeMarker 2.3.35, and the one-file Flexporter import change",
    "contingency": "C: the same on HAPI 8.12.1; if neither compiles or passes §13, the generator stays blocked (no waiver)",
    "jre": {"main": "Debian openjdk-21-jre-headless pinned to an exact version from trixie-security, with the changelog/tracker check per advisory repeated at build time",
            "contingency": "Temurin JRE tarball pinned by SHA-256 and signature, only after per-CVE patch evidence for that build"},
    "status": "candidate strategy only; no build, scan or execution authorized",
}


TRANSITIONS = "docs/evidence/source-transitions.json"


def build(stage: Path, san, inputs: Path, src: Path, jars: Path, release: Path) -> None:
    files = {
        "baseline.json": baseline(src, release),
        "jar-inventory.json": inventory(release),
        "api-matrix.json": api_matrix(src, jars),
        "fhir-lines.json": fhir_lines(inputs),
        "vulnerabilities.json": vulnerabilities(inputs),
        "runtime-java.json": runtime_java(inputs),
        "libraries.json": {"freemarker_and_commons_text": FREEMARKER_TEXT, "graalvm_and_unknown": GRAAL_UNKNOWN},
        "decision.json": {"class": "analysis with labelled evidence; proposed, not approved",
                          "alternatives": ALTERNATIVES, "matrix_columns": MATRIX_COLUMNS, "matrix": MATRIX,
                          "code_changes": CODE_CHANGES, "supply_chain_plan": SUPPLY_CHAIN,
                          "regression_plan": REGRESSION, "recommendation": RECOMMENDATION},
    }
    srcs = ["tools/images/synthea_compat_evidence.py", "tools/images/archive_inventory.py",
            "tools/images/hapi_static_evidence.py", TRANSITIONS]
    ins = sorted(p.relative_to(inputs).as_posix() for p in inputs.rglob("*") if p.is_file())
    jar_list = sorted(p.name for p in jars.glob("*.jar"))
    files["provenance.json"] = {
        "schema": SCHEMA, "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "classes": {"measured": "release jar (whole-file hash, ZIP metadata), Synthea source text, class and method tables of Maven Central jars",
                    "historical-measured": "generator SBOM and Grype scan of 2026-12-11 in docs/evidence/v0.3.0/images; not re-run",
                    "documentary": "Maven Central POMs and metadata, Debian tracker, changelog and archive versions, Apache release notes, GitHub Advisory Database, OpenJDK advisories",
                    "new-scan": "none", "execution": "none: no Java, JAR, Gradle, Maven, build, container or scanner"},
        "sources": [{"path": s, "sha256": _sha((ROOT / s).read_bytes())} for s in srcs],
        "historical_inputs": [{"path": f"docs/evidence/v0.3.0/images/{n}", "sha256": _sha((HIST / n).read_bytes())}
                              for n in ("sbom/generator.spdx.json.gz", "scan/generator.grype.json.gz")],
        "synthea_source": {"commit": (src / ".git/HEAD").read_text().strip(), "build_gradle_sha256": _sha((src / "build.gradle").read_bytes())},
        "release_jar": {"name": release.name, "sha256": _sha_file(release)},
        "maven_jars": [{"name": n, "sha256": _sha_file(jars / n), "verified": "SHA-1 published by Maven Central"} for n in jar_list],
        "external_inputs": [{"name": n, "sha256": _sha((inputs / n).read_bytes())} for n in ins],
        "reused": "inputs under reused/ are byte-identical copies of A-25 (OpenJDK advisories, Adoptium) and A-24b (advisory queries, HAPI POMs) inputs",
        "external_origins": ["https://github.com/synthetichealth/synthea (tag v4.0.0; release asset synthea-with-dependencies.jar)",
                             "https://repo1.maven.org/maven2 (ca.uhn.hapi.fhir, org.freemarker, org.apache.commons, com.google.guava, org.yaml, com.jayway.jsonpath, com.thoughtworks.xstream, net.minidev, org.graalvm, com.ibm.icu)",
                             "https://security-tracker.debian.org/tracker (openjdk-21 and two CVE pages)",
                             "https://metadata.ftp-master.debian.org/changelogs (openjdk-21 21.0.13.1+2-1~deb13u1)",
                             "https://qa.debian.org/madison.php (openjdk-21)",
                             "https://commons.apache.org/proper/commons-text/changes.html",
                             "https://freemarker.apache.org/docs (version history 2.3.32 to 2.3.35)",
                             "https://api.github.com/advisories (ecosystem maven)"],
    }
    for name, obj in files.items():
        san.persist(structured(obj), stage / name)
    san.persist({"sanitization": san.report(), "note": "counts per kind only"}, stage / "SANITIZATION-REPORT.json")
    entries = [{"path": f.name, "bytes": f.stat().st_size, "sha256": _sha(f.read_bytes())} for f in sorted(stage.iterdir())]
    (stage / "MANIFEST.json").write_text(json.dumps({"schema": SCHEMA, "entries": entries}, indent=1, sort_keys=True) + "\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    for a in ("--inputs", "--src", "--jars", "--release", "--out"):
        ap.add_argument(a, type=Path, required=True)
    ap.add_argument("--staging", type=Path)
    a = ap.parse_args(argv)
    from tools.security import safe_publish as SP
    from tools.security.evidence_sanitizer import EvidenceSanitizer
    san = EvidenceSanitizer()
    res = SP.publish(lambda stage: build(stage, san, a.inputs, a.src, a.jars, a.release), a.out, san,
                     staging_root=a.staging)
    print(json.dumps({"files": res["files"], "bytes": res["bytes"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
