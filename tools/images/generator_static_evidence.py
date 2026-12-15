"""A-24b phase 1: publish the static generator investigation through safe_publish (doc 49 §11).

    python3 tools/images/generator_static_evidence.py --inputs DIR --out docs/evidence/a24b-generator-static [--staging DIR]

Static only. Nothing here runs Java, Gradle, Maven, a container or the generator. It reads:
- committed historical evidence: the generator SBOM and Grype scan of 2026-12-11 (docs/evidence/v0.3.0/images);
- `--inputs`: metadata collected by read-only public queries (doc 49 §7):
  - `jar-v4.0.0-meta.json`: ZIP central directory summary and small metadata entries of the official
    Synthea v4.0.0 release asset, read by HTTP Range (MANIFEST.MF, pom.properties, class-file headers);
    the jar itself was never downloaded whole nor executed;
  - `jar-versions.json`: small embedded version files (FreeMarker version.properties, GraalVM native-image
    properties, Kotlin module markers);
  - `build.gradle.v4.0.0`, `build.gradle.master`: the official build scripts (Apache-2.0);
  - `ghsa-queries.json`: GitHub Advisory Database answers per Maven coordinate, with the query time;
  - `hapi-<v>.pom`: HAPI FHIR parent POMs from Maven Central (fhir_core_version property).

Evidence classes, never mixed: `historical-measured` (the 2026-12-11 scan, not re-run), `static-measured`
(bytes read from the official asset), `documentary` (official metadata and advisory databases as of the
query time), `hypothesis`. No new scan exists: nothing here is a current vulnerability count.
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import gzip
import hashlib
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SCHEMA = "pdr.a24b-generator-static/1.0"
HIST = ROOT / "docs/evidence/v0.3.0/images"
JAR_URL = "https://github.com/synthetichealth/synthea/releases/download/v4.0.0/synthea-with-dependencies.jar"
PINNED_SHA256 = "ed43c20ad40ba5c3bc724503a5af032715fe3c491620b766148e7c2361e6ecc1"
HAPI_POMS = ("8.8.3", "8.10.3", "8.12.1", "9.0.1")


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _purl(p: dict) -> str:
    return next((r["referenceLocator"] for r in p.get("externalRefs", []) if r.get("referenceType") == "purl"), "")


def historical() -> dict:
    sbom = json.load(gzip.open(HIST / "sbom/generator.spdx.json.gz"))
    scan = json.load(gzip.open(HIST / "scan/generator.grype.json.gz"))
    in_jar = sorted(_purl(p) for p in sbom["packages"]
                    if _purl(p).startswith("pkg:maven") and "synthea-with-dependencies" in p.get("sourceInfo", ""))
    crit = [m for m in scan["matches"] if m["vulnerability"]["severity"] == "Critical"]
    pairs = sorted({(m["vulnerability"]["id"], m["artifact"]["purl"]) for m in crit})
    adv = collections.defaultdict(lambda: {"cves": set(), "components": set(), "fixed_in": set(), "kev": False, "epss": None})
    for m in crit:
        v = m["vulnerability"]
        a = adv[v["id"]]
        a["cves"].update(r["id"] for r in m.get("relatedVulnerabilities") or [])
        a["components"].add(m["artifact"]["purl"])
        a["fixed_in"].update((v.get("fix") or {}).get("versions") or [])
        a["kev"] = a["kev"] or bool(v.get("knownExploited"))
        a["epss"] = max([e.get("epss", 0) for e in v.get("epss") or []] or [0])
    sev = collections.Counter(m["vulnerability"]["severity"] for m in scan["matches"] if m["artifact"]["purl"] in in_jar)
    d = scan["descriptor"]
    st = d["db"]["status"]
    return {
        "evidence_class": "historical-measured (2026-12-11; not re-run; not a current count)",
        "scanner": {"name": d["name"], "version": d["version"], "scanned_at": d.get("timestamp")},
        "db": {"schema_version": st["schemaVersion"], "built": st["built"]},
        "sbom": {"tool": [c for c in sbom["creationInfo"]["creators"] if c.startswith("Tool:")], "created": sbom["creationInfo"]["created"],
                 "maven_components_in_jar": len(in_jar)},
        "critical": {
            "occurrences": len(crit), "cve_component_pairs": len(pairs), "unique_advisories": len(adv),
            "unique_cves": len(set().union(*(a["cves"] for a in adv.values()))), "components": len({p for _, p in pairs}),
            "kev": sum(a["kev"] for a in adv.values()),
            "advisories": {k: {"cves": sorted(a["cves"]), "components": sorted(a["components"]), "fixed_in": sorted(a["fixed_in"]),
                               "kev": a["kev"], "epss_max": a["epss"]} for k, a in sorted(adv.items())},
            "dependency_kind": "all in the Synthea fat jar; commons-text 1.9 is a direct declaration of build.gradle, "
                               "the nine org.hl7.fhir.* 5.6.36 modules are transitive through hapi-fhir 6.1.0",
            "severity_source": "scanner severity (GitHub advisory namespace github:language:java); vendor severity not separately published",
        },
        "jar_components_by_severity": dict(sev),
    }


def jar(inputs: Path) -> dict:
    meta = json.loads((inputs / "jar-v4.0.0-meta.json").read_text())
    vers = json.loads((inputs / "jar-versions.json").read_text())
    mf = dict(l.split(": ", 1) for l in meta["manifest"].splitlines() if ": " in l)
    mf.pop("Build-OS", None)  # host detail of the release builder; not needed
    fm = dict(l.split("=", 1) for l in vers["freemarker/version.properties"].splitlines() if "=" in l and not l.startswith("#"))
    poms = sorted({(v["groupId"], v["artifactId"], v["version"]) for v in meta["pom_properties"].values()})
    gradle = (inputs / "build.gradle.v4.0.0").read_text()
    decl = [d for d in re.findall(r"^\s*implementation ['\"]([^:'\"]+):([^:'\"]+):([^'\"]+)['\"]", gradle, re.M)]
    ids = {(g, a) for g, a, _ in poms}
    graal = sorted({"/".join(k.split("/")[2:4]) for k in vers if k.startswith("META-INF/native-image/")})
    return {
        "evidence_class": "static-measured (official release asset read by HTTP Range; never executed, never downloaded whole)",
        "asset": {"url": JAR_URL, "size": meta["size"], "github_asset_digest": "sha256:" + PINNED_SHA256,
                  "pinned_in_dockerfile_and_upstream": PINNED_SHA256,
                  "local_hash": "not recomputed (the whole jar was not downloaded); identity rests on the GitHub asset digest "
                                "equal to the pin, the size and the central-directory hash",
                  "central_directory_sha256": meta["cd_sha256"]},
        "zip": {"entries": meta["entries"], "classes": meta["classes"], "nested_archives": meta["nested_jars"],
                "multi_release_versions": [v for v in meta["multi_release_versions"] if v],
                "class_major_sample": meta["class_major_sample"], "class_major_meaning": {"51": "Java 7", "52": "Java 8", "55": "Java 11", "61": "Java 17"}},
        "manifest": mf,
        "provenance": {
            "tag": "v4.0.0 -> commit 0185c09ea9d10a822c6f5f3ef9bdcbcbe960c813 (2026-03-05T22:20:25Z, '4.0.0 release'), target branch jdk25",
            "jar_built_from": "a07a65555693beb64350c2fed7a8ded8901399c0 (MANIFEST Build-Version v3.4.0-18-ga07a65555, 2026-03-05T16:23:31Z)",
            "difference": "the tag commit is one commit ahead of the jar's build commit and changes only build.gradle "
                          "mavenVersion '3.4.1-SNAPSHOT' -> '4.0.0': the same source code, but the jar was not built from the tag",
            "release_signing": "none published (no signature or attestation asset on the release)",
            "licence": "Apache-2.0 (repository licence)",
        },
        "identified_by_pom_properties": [f"{g}:{a}:{v}" for g, a, v in poms],
        "declared_without_pom_properties": [f"{g}:{a}:{v}" for g, a, v in decl if (g, a) not in ids and a not in ("jsbml",)],
        "confirmed_from_embedded_files": {
            "org.freemarker:freemarker": {"version": fm.get("version"), "source": "freemarker/version.properties", "build": fm.get("buildTimestamp")},
            "org.graalvm.*": {"modules_present": graal, "version": "25.0.1 per build.gradle (documentary); no version string read"},
            "kotlin/okhttp": {"present": [k for k in vers if k.endswith(".kotlin_module")], "version": "okhttp 4.10.0 per build.gradle; kotlin-stdlib and okio transitive, version not read (hypothesis 1.6.20 / 3.0.0)"},
        },
        "unidentified": [
            "lib/sbscl/SimulationCoreLibrary_v1.5_slim.jar contents (a local file dependency, no Maven identity; repackaged classes)",
            "GraalVM shadowed icu4j and xz (org/graalvm/shadowed): versions not read",
            "transitive dependencies of info.cqframework 2.1.0, okhttp 4.10.0 and GraalVM 25.0.1 without pom.properties",
            "export/cms_uat_map.zip, export/cms_uat_provider_map.zip: data archives (not inspected)",
        ],
        "scanner_blind_spot": "components without pom.properties were not identified by Syft in 2026-12-11 and so were never matched by Grype",
    }


def alternatives(inputs: Path) -> dict:
    g4 = (inputs / "build.gradle.v4.0.0").read_bytes()
    gm = (inputs / "build.gradle.master").read_bytes()
    diff = [(a, b) for a, b in zip(g4.decode().splitlines(), gm.decode().splitlines()) if a != b]
    hapi = {}
    for v in HAPI_POMS:
        t = (inputs / f"hapi-{v}.pom").read_text()
        hapi[v] = {"fhir_core_version": re.search(r"<fhir_core_version>([^<]+)", t).group(1),
                   "commons_text_version": (re.search(r"<commons_text_version>([^<]+)", t) or [None, None])[1]}
    return {
        "evidence_class": "documentary (official GitHub releases API, official build.gradle, Maven Central POMs; as of the query time)",
        "releases": {
            "v4.0.0": {"published": "2026-03-05T22:37:08Z", "commit": "0185c09ea9d10a822c6f5f3ef9bdcbcbe960c813", "asset_size": 201164144,
                       "asset_digest": "sha256:" + PINNED_SHA256},
            "master-branch-latest": {"published": "2026-11-25T14:39:49Z", "commit": "0857400eacbbecc5a67c7d05740efa227d22db39",
                                     "kind": "rolling build of master, not a versioned release", "mavenVersion": "4.0.1-SNAPSHOT",
                                     "asset_digest": "sha256:1f3db1eba5fc4bb0808e1eab7a863801ddf77887ab71705f142ea9092390c15f",
                                     "commits_ahead_of_v4.0.0": 62, "commits_behind": 6},
            "v3.4.0": {"published": "2025-11-05T16:29:23Z", "note": "older; not a remediation candidate"},
        },
        "build_gradle": {"v4.0.0_sha256": _sha(g4), "master_sha256": _sha(gm),
                         "differences": [{"v4.0.0": a.strip(), "master": b.strip()} for a, b in diff],
                         "conclusion": "master declares exactly the same dependencies as v4.0.0 (commons-text 1.9, hapi-fhir 6.1.0, "
                                       "freemarker 2.3.31): no official fixed build exists"},
        "reproducibility_of_official_source": {
            "gradle_wrapper": "9.2.1, no distributionSha256Sum",
            "dependency_locking": "absent", "verification_metadata": "absent (no gradle/verification-metadata.xml)",
            "repositories": ["mavenCentral()", "oss.sonatype.org snapshots"], "shadow_plugin": "com.gradleup.shadow 8.3.9",
            "java": "sourceCompatibility 17; release jar built with JDK 17.0.18",
        },
        "hapi_fhir_lines": hapi,
        "advisory_queries": _advisories(json.loads((inputs / "ghsa-queries.json").read_text())),
    }


def _advisories(q: dict) -> dict:
    """Ranges are kept for Critical advisories (the gate's subject); for the others only id, CVE, severity and
    date: their four-part version ranges are read as addresses by the sanitizer, and they are not needed here."""
    res = {c: [a if a["severity"] == "critical" else {k: a[k] for k in ("ghsa", "cve", "severity", "published")} for a in v]
           for c, v in q["results"].items()}
    return {"queried_at": q["queried_at"], "source": q["source"], "results": res,
            "note": "absence of an advisory at the query time is not proof of zero findings in a future scan"}


def build(stage: Path, san, inputs: Path) -> None:
    hist = historical()
    files = {"historical-criticals.json": hist, "jar-inventory.json": jar(inputs), "alternatives.json": alternatives(inputs)}
    srcs = ["tools/images/generator_static_evidence.py", "docs/evidence/v0.3.0/images/sbom/generator.spdx.json.gz",
            "docs/evidence/v0.3.0/images/scan/generator.grype.json.gz", "docs/evidence/v0.3.0/images/synthea-equivalence.json"]
    ins = sorted(p.name for p in inputs.iterdir() if p.is_file())
    files["provenance.json"] = {
        "schema": SCHEMA, "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "classes": {"historical-measured": "2026-12-11 Syft/Grype output, committed; not re-run",
                    "static-measured": "bytes of the official release asset read by HTTP Range (metadata entries only)",
                    "documentary": "official metadata and advisory databases at the query time",
                    "new-scan": "none", "execution": "none: no Java, Gradle, Maven, container or generator run"},
        "sources": [{"path": s, "sha256": _sha((ROOT / s).read_bytes())} for s in srcs],
        "external_inputs": [{"name": n, "sha256": _sha((inputs / n).read_bytes())} for n in ins],
        "external_origins": ["https://api.github.com/repos/synthetichealth/synthea (releases, tags, compare, contents)",
                             JAR_URL + " (HTTP Range: central directory and small metadata entries only)",
                             "https://api.github.com/advisories", "https://repo1.maven.org/maven2/ca/uhn/hapi/fhir/"],
    }
    for name, obj in files.items():
        san.persist(obj, stage / name)
    san.persist({"sanitization": san.report(), "note": "counts per kind only"}, stage / "SANITIZATION-REPORT.json")
    entries = [{"path": f.name, "bytes": f.stat().st_size, "sha256": _sha(f.read_bytes())} for f in sorted(stage.iterdir())]
    (stage / "MANIFEST.json").write_text(json.dumps({"schema": SCHEMA, "entries": entries}, indent=1, sort_keys=True) + "\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--inputs", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--staging", type=Path)
    a = ap.parse_args(argv)
    from tools.security import safe_publish as SP
    from tools.security.evidence_sanitizer import EvidenceSanitizer
    san = EvidenceSanitizer()
    res = SP.publish(lambda stage: build(stage, san, a.inputs), a.out, san, staging_root=a.staging)
    print(json.dumps({"files": res["files"], "bytes": res["bytes"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
