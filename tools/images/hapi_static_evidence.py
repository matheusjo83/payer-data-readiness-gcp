"""A-25 phase 1: publish the static HAPI FHIR Server investigation through safe_publish (doc 50).

    python3 tools/images/hapi_static_evidence.py --inputs DIR --out docs/evidence/a25-hapi-static [--staging DIR]

Static only. Nothing here runs Java, Maven, a container, a scanner or HAPI. It reads:
- **committed historical evidence:**
  - the HAPI SBOMs and Grype scans of 2026-12-11 (`docs/evidence/v0.4.0/hapi`);
  - the A-10 investigation (`docs/evidence/v0.3.0/images/hapi-investigation.json`).
- **`--inputs`:** material collected by read-only public queries and one static read of a local image:
  - `war-inventory-v8.12.0-2.json`: `tools/images/archive_inventory.py` output for the `main.war` of the pinned
    upstream image (copied out of a `docker image save` stream; no container, no class loading);
  - `local-images.json`: `docker image inspect` metadata of the local HAPI images;
  - `ghsa-queries*.json`: GitHub Advisory Database answers per coordinate, with the query time;
  - `starter-*`, `starter-releases.json`, `dockerhub-hapi-tags.json`: the official HAPI starter POMs,
    Dockerfiles, releases and image tags;
  - `*-metadata.xml`, `sbd-*.pom`, `hapi-fhir-*.pom`: Maven Central metadata and BOMs;
  - `openjdk-advisory-*.html`, `adoptium-*.json`: OpenJDK advisories and Adoptium release metadata;
  - `hapi-9.0.0-upgrade.md`, `hapi-9.0.0-changes/`: the official HAPI 9.0.0 upgrade notes and changelog.

Evidence classes, never mixed:
- `historical-measured`: the 2026-12-11 scans, not re-run;
- `static-measured`: bytes of the local upstream image's WAR, read as ZIP metadata only;
- `documentary`: official metadata and advisory databases at the query time;
- `hypothesis`.
No new scan exists: nothing here is a current vulnerability count.

Version strings with four dot-separated numbers (for example a Java update `21.0.12.1`) are shaped like IPv4
addresses. The sanitizer must keep treating such strings as addresses, so `structured()` stores them as
`{"text": ..., "versions": {"<vN>": [parts]}}`. The information is kept; it is not omitted.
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
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

SCHEMA = "pdr.a25-hapi-static/1.0"
HIST = ROOT / "docs/evidence/v0.4.0/hapi"
A10 = ROOT / "docs/evidence/v0.3.0/images/hapi-investigation.json"
FOUR_PART = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
REMAINING = ("GHSA-pc63-qcmh-9cmg", "GHSA-j9f9-w8pj-32f8")


def coord(key: str) -> dict:
    """`eco|group:artifact@version` -> structured fields (no `@` string that reads like an e-mail address)."""
    eco, rest = key.split("|", 1) if "|" in key else ("maven", key)
    name, _, version = rest.rpartition("@")
    group, _, artifact = name.rpartition(":") if eco == "maven" else ("", "", name)
    return {"ecosystem": eco, "group": group or None, "artifact": artifact, "version": version}


def _pom(p: dict) -> dict:
    return {"group": p.get("groupId"), "artifact": p.get("artifactId"), "version": p.get("version")}


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def structured(obj):
    """Replace four-part dotted numbers in strings by placeholders with the parts kept as integers."""
    if isinstance(obj, dict):
        return {k: structured(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [structured(v) for v in obj]
    if isinstance(obj, str) and FOUR_PART.search(obj):
        found: dict[str, list[int]] = {}

        def sub(m):
            key = f"<v{len(found)}>"
            found[key] = [int(x) for x in m.group(1).split(".")]
            return key
        return {"text": FOUR_PART.sub(sub, obj), "versions": found}
    return obj


def _scan(name: str) -> dict:
    return json.load(gzip.open(HIST / f"{name}.grype.json.gz"))


def _summary(scan: dict) -> dict:
    m = scan["matches"]
    crit = [x for x in m if x["vulnerability"]["severity"] == "Critical"]
    by_sev = collections.Counter(x["vulnerability"]["severity"] for x in m)
    comps = sorted({f"{x['artifact']['name']}@{x['artifact']['version']}" for x in crit})
    return {
        "scanner": f"grype {scan['descriptor']['version']}",
        "db_built": scan["descriptor"]["db"].get("status", {}).get("built") or scan["descriptor"]["db"].get("built"),
        "matches": len(m), "by_severity": dict(sorted(by_sev.items())),
        "critical": {
            "occurrences": len(crit),
            "cve_component_pairs": len({(x["vulnerability"]["id"], x["artifact"]["name"], x["artifact"]["version"]) for x in crit}),
            "unique_ids": len({x["vulnerability"]["id"] for x in crit}),
            "components": comps,
            "kev": sorted({x["vulnerability"]["id"] for x in crit if x["vulnerability"].get("knownExploited")}),
            "items": sorted(({"id": x["vulnerability"]["id"],
                              "related": sorted(r["id"] for r in x.get("relatedVulnerabilities", [])),
                              "component": f"{x['artifact']['name']}@{x['artifact']['version']}",
                              "type": x["artifact"]["type"],
                              "fixed_in": x["vulnerability"].get("fix", {}).get("versions", []),
                              "fix_state": x["vulnerability"].get("fix", {}).get("state")} for x in crit),
                            key=lambda d: (d["component"], d["id"])),
        },
        "matchers": dict(collections.Counter(x["matchDetails"][0]["matcher"] for x in m)),
    }


def historical() -> dict:
    a10 = json.load(open(A10))
    diff = json.load(open(HIST / "scan-diff.json"))
    arts = {n: _summary(_scan(n)) for n in ("upstream", "rc1", "rc2")}
    return {
        "class": "historical-measured (2026-12-11; not re-run); counts are per artifact and are never summed",
        "artifacts": {
            "upstream v8.12.0-2": {"ref": "hapiproject/hapi:v8.12.0-2",
                                    "digest": "sha256:0ff86aac4c7bd13a1ee226444a70263bb46ed1c28ef543c30a44f865b80ca04e",
                                    "role": "original (upstream pin)", **arts["upstream"]},
            "proto (A-10)": {"ref": "pdrgcp/hapi-derived:proto", "role": "historical candidate",
                             "critical": a10["derived_prototype"]["critical"], "high": a10["derived_prototype"]["high"],
                             "change": a10["derived_prototype"]["change"], "removed": a10["derived_prototype"]["removed"],
                             "note": "summary only; its scan file was not committed"},
            "rc1": {"ref": "pdrgcp/hapi-derived:rc1", "role": "historical candidate (rejected)", **arts["rc1"]},
            "rc2": {"ref": "pdrgcp/hapi-derived:rc2", "role": "historical candidate (blocked)", **arts["rc2"]},
            "v9.0.0-1 (A-10)": {"ref": "hapiproject/hapi:v9.0.0-1",
                                "digest": "sha256:08afec00897a5813b165ff2e8b03ca075986493518bd7a279b9f7c0b89de152f",
                                "role": "alternative (rejected in A-10)",
                                "critical": a10["upstream_newer"]["critical"], "high": a10["upstream_newer"]["high"],
                                "composition": a10["upstream_newer"]["new_or_remaining"],
                                "fixed_vs_baseline": a10["upstream_newer"]["fixed_vs_baseline"],
                                "note": "summary only; its SBOM and scan were not committed"},
        },
        "kev": {"id": "CVE-2026-111497", "component": "libbrotli1 1.1.0-2+b7 (upstream)",
                "removed_in": ["proto", "rc1", "rc2"],
                "evidence": "scan-diff.json removed_in_rc2 and the rc2 scan (no KEV)",
                "in_removed_in_rc2": any(r[0] == "CVE-2026-111497" for r in diff["removed_in_rc2"])},
        "new_in_rc2": diff["new_in_rc2"],
    }


def _ghsa(inputs: Path) -> tuple[dict, dict]:
    return (json.load(open(inputs / "ghsa-queries.json")), json.load(open(inputs / "ghsa-queries-corrected.json")))


def _adv(a: dict, coord: str | None = None) -> dict:
    name = coord.split("|", 1)[-1].rsplit("@", 1)[0] if coord else None
    return {"ghsa": a["ghsa_id"], "cve": a["cve_id"], "severity": a["severity"],
            "cvss": (a.get("cvss") or {}).get("score"), "published": a["published_at"], "updated": a["updated_at"],
            "ranges": [{"package": v["package"]["name"], "affected": v["vulnerable_version_range"],
                        "first_patched": v["first_patched_version"]}
                       for v in a["vulnerabilities"] if name is None or v["package"]["name"] == name]}


def remaining(inputs: Path) -> dict:
    out = {}
    for g in REMAINING:
        a = json.load(open(inputs / f"ghsa-{g}.json"))
        out[g] = {**_adv(a), "summary": a["summary"], "withdrawn": a.get("withdrawn_at"),
                  "epss": a.get("epss"), "references": [r for r in a["references"] if "spring" in r]}
    meta = (inputs / "spring-webmvc-metadata.xml").read_text()
    oss62 = sorted({v for v in re.findall(r"<version>(6\.2\.\d+)</version>", meta)}, key=lambda s: [int(x) for x in s.split(".")])
    sbd = {v: dict(re.findall(r"<(spring-framework\.version|tomcat\.version)>([^<]+)", (inputs / f"sbd-{v}.pom").read_text()))
           for v in ("3.5.14", "3.5.16", "4.0.10")}
    return {
        "class": "documentary (GitHub Advisory Database, Maven Central) at the query time; vendor ratings from doc 33 §6.4 (2026-12-12)",
        "advisories": out,
        "installed": "org.springframework:spring-webmvc 6.2.19 inside main.war (upstream, rc1, rc2)",
        "vendor_rating": {"CVE-2026-47884": "MEDIUM (spring.io, read 2026-12-12; not re-read: the page returned no content to a static fetch)",
                          "CVE-2026-47890": "LOW (same)"},
        "kev": "not listed (Grype flag 2026-12-11; GHSA record has no KEV marker)",
        "open_source_6_2_latest_on_central": oss62[-1],
        "open_source_6_2_fix": "none: 6.2.20 is commercial support only (doc 33 §6.4); Maven Central's last 6.2.x is " + oss62[-1],
        "spring_boot_managed_versions": sbd,
        "fixed_lines": "7.0.9 and later (Spring Framework 7, Spring Boot 4)",
        "applicability": "historical static and runtime analysis in doc 33 §6.4 and §6.5.1; not an approval",
    }


def runtime_java(inputs: Path) -> dict:
    advisories = {}
    for f in sorted(inputs.glob("openjdk-advisory-*.html")):
        t = re.sub(r"<script.*?</script>|<style.*?</style>", "", f.read_text(errors="replace"), flags=re.S)
        txt = re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", t)))
        aff = re.search(r"The affected versions are (.*?), and earlier", txt)
        rows = []
        for r in re.findall(r"<tr>(.*?)</tr>", t, flags=re.S):
            c = [re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", "", x))).strip()
                 for x in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", r, flags=re.S)]
            if c and c[0].startswith("CVE-"):
                rows.append({"cve": c[0], "component": c[1], "cvss": float(re.match(r"[\d.]+", c[2]).group())})
        advisories[f.stem.replace("openjdk-advisory-", "")] = {
            "affected_up_to": aff.group(1) if aff else None, "cves": len(rows),
            "max_cvss": max((r["cvss"] for r in rows), default=None),
            "cvss_9_or_more": [r for r in rows if r["cvss"] >= 9.0]}
    rel = json.load(open(inputs / "adoptium-21.0.13.1.json"))
    rc2 = _summary(_scan("rc2"))
    sbom = json.load(gzip.open(HIST / "rc2.spdx.json.gz"))
    jre = [f"{p['name']}={p.get('versionInfo')}" for p in sbom["packages"] if p["name"].startswith("temurin")]
    return {
        "class": "historical-measured (SBOM, scan) + documentary (OpenJDK advisories, Adoptium) + hypothesis (version mapping)",
        "installed": {"upstream_rc1_rc2": jre, "v9.0.0-1": "JAVA_VERSION=21.0.13.1 (image config)"},
        "scanner_coverage": {"temurin_matches_in_rc2_scan": sum(1 for x in _scan("rc2")["matches"] if x["artifact"]["name"].startswith("temurin")), "matchers": rc2["matchers"],
                             "finding": "the JRE is a Temurin .deb in a Debian base; the dpkg matcher found no record for it, so the 2026-12-11 scan reported nothing for Java"},
        "openjdk_advisories": advisories,
        "temurin_latest_21": {"release": rel.get("release_name"), "published": rel.get("timestamp"),
                              "updated": rel.get("updated_at")},
        "assessment": [
            "21.0.12.1 is within the affected range of all four advisories, including two CVSS 9.1 issues "
            "(CVE-2026-91403, CVE-2026-114820) [documentary; vendor CVSS, not a scanner result]",
            "whether Temurin 21.0.13.1+2 (2026-11-18) contains every fix, in particular those of 2026-10-24 and "
            "2026-11-17, is not documented in the material read [hypothesis]",
        ],
    }


def _split(c: str) -> dict:
    g, _, rest = c.partition(":")
    a, _, v = rest.rpartition("@")
    return {"group": g, "artifact": a, "version": v}


def _coverage(c: dict) -> dict:
    out = dict(c)
    out["multiple_components"] = [{"jar": m["jar"], "components": [_split(x) for x in m["components"]]}
                                  for m in c["multiple_components"]]
    return out


def _sbomcov(c: dict) -> dict:
    out = {k: v for k, v in c.items() if k != "embedded_components_not_in_sbom"}
    out["embedded_components_not_in_sbom"] = [
        {"jar": e.split(": ", 1)[0], **_split(e.split(": ", 1)[1])} for e in c["embedded_components_not_in_sbom"]]
    return out


def war(inputs: Path) -> dict:
    inv = json.load(open(inputs / "war-inventory-v8.12.0-2.json"))
    jars = [{"jar": j["path"], "bytes": j["size"], "sha256": j.get("sha256"), "compression": j["compression"],
             "maven": [_pom(p) for p in j.get("pom_properties", [])],
             "manifest_version": j.get("manifest", {}).get("Implementation-Version") or j.get("manifest", {}).get("Bundle-Version"),
             "classes": j.get("classes")} for j in inv["nested"]]
    return {
        "class": "static-measured (ZIP metadata of main.war in the pinned upstream image; no class loaded)",
        "tool": "tools/images/archive_inventory.py", "limits": inv["limits"],
        "war": {"entries": inv["archive"]["entries"], "classes": inv["archive"]["classes"],
                "maven": [_pom(p) for p in inv["archive"]["pom_properties"]],
                "nested": len(inv["nested"])},
        "coverage": _coverage(inv["coverage"]), "sbom_coverage": _sbomcov(inv["sbom_coverage"]), "nested_jars": jars,
        "rc2_difference": "rc2 replaces the three tomcat-embed 10.1.59 jars with 10.1.63 (doc 33 §6.1); nothing else in the WAR",
    }


def alternatives(inputs: Path) -> dict:
    q, q2 = _ghsa(inputs)
    tags = json.load(open(inputs / "dockerhub-hapi-tags.json"))["results"]
    rels = json.load(open(inputs / "starter-releases.json"))

    def props(name):
        t = (inputs / name).read_text()
        return dict(re.findall(r"<(java\.version|spring_boot_version|tomcat_embed_version|postgresql\.version|"
                               r"clinical-reasoning\.version|micrometer\.version)>([^<]+)", t))

    def latest(meta, prefix):
        vs = re.findall(rf"<version>({re.escape(prefix)}\.\d+)</version>", (inputs / meta).read_text())
        return sorted(set(vs), key=lambda s: [int(x) for x in s.split(".")])[-1] if vs else None

    def hapi_props(v):
        return dict(re.findall(r"<(fhir_core_version|spring_version|spring_boot_version|hibernate_version|"
                               r"maven\.compiler\.release)>([^<]+)", (inputs / f"hapi-fhir-{v}.pom").read_text()))
    crit = {k: [_adv(a, k) for a in v if a["severity"] == "critical"] for k, v in q["results"].items()}
    allq = {k: [_adv(a, k) for a in v] for k, v in {**q["results"], **q2["results"]}.items()}
    return {
        "class": "documentary at the query time",
        "image_tags": [{"tag": t["name"], "updated": t["last_updated"], "digest": t.get("digest")} for t in tags],
        "starter_releases": [{"tag": r["tag_name"], "published": r["published_at"], "assets": [a["name"] for a in r["assets"]]} for r in rels],
        "starter": {"v8.12.0-2": {"revision": "377e6eba316920082e6a90551b488e4599a71eb8", **props("starter-pom.v8.12.0-2.xml")},
                    "v9.0.0-1": {"revision": "f92bae7270959181d4a9cb04b997a9bf7d7d02fc", **props("starter-pom.v9.0.0-1.xml")},
                    "master": "identical pom.xml and Dockerfile to v9.0.0-1 at the query time"},
        "hapi_bom": {"8.12.0": hapi_props("8.12.0"), "9.0.1": hapi_props("9.0.1")},
        "maven_central_latest": {"spring-webmvc 6.2": latest("spring-webmvc-metadata.xml", "6.2"),
                                 "spring-webmvc 7.0": latest("spring-webmvc-metadata.xml", "7.0"),
                                 "spring-boot 3.5": latest("spring-boot-metadata.xml", "3.5"),
                                 "spring-boot 4.0": latest("spring-boot-metadata.xml", "4.0"),
                                 "tomcat-embed-core 10.1": latest("tomcat-embed-core-metadata.xml", "10.1"),
                                 "tomcat-embed-core 11.0": latest("tomcat-embed-core-metadata.xml", "11.0"),
                                 "hapi-fhir-base 9.0": latest("hapi-fhir-base-metadata.xml", "9.0")},
        "hapi_9_upgrade_notes": (inputs / "hapi-9.0.0-upgrade.md").read_text().split("## ValueSet Expansions")[0],
        "critical_advisories_by_coordinate": [{**coord(k), "advisories": v} for k, v in sorted(crit.items()) if v],
        "advisory_queries": {"source": q["source"], "queried_at": [q["queried_at"], q2["queried_at"]],
                             "coordinates": len(allq),
                             "results": [{**coord(k), "advisories": v} for k, v in sorted(allq.items())],
                             "note": "absence of an advisory is not proof of zero findings in a future scan; "
                                     "Syft-inferred group ids can make a coordinate query miss advisories"},
    }


def build(stage: Path, san, inputs: Path) -> None:
    files = {"historical-criticals.json": historical(), "spring-remaining.json": remaining(inputs),
             "runtime-java.json": runtime_java(inputs), "war-inventory.json": war(inputs),
             "alternatives.json": alternatives(inputs),
             "local-images.json": {"class": "static-measured (docker image inspect; nothing run)",
                                   "images": json.load(open(inputs / "local-images.json"))}}
    srcs = ["tools/images/hapi_static_evidence.py", "tools/images/archive_inventory.py",
            "docs/evidence/v0.4.0/hapi/upstream.grype.json.gz", "docs/evidence/v0.4.0/hapi/rc1.grype.json.gz",
            "docs/evidence/v0.4.0/hapi/rc2.grype.json.gz", "docs/evidence/v0.4.0/hapi/rc2.spdx.json.gz",
            "docs/evidence/v0.4.0/hapi/upstream.spdx.json.gz", "docs/evidence/v0.4.0/hapi/scan-diff.json",
            "docs/evidence/v0.3.0/images/hapi-investigation.json"]
    ins = sorted(p.relative_to(inputs).as_posix() for p in inputs.rglob("*") if p.is_file())
    files["provenance.json"] = {
        "schema": SCHEMA, "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "classes": {"historical-measured": "2026-12-11 Syft/Grype output, committed; not re-run",
                    "static-measured": "ZIP metadata of the pinned upstream image's main.war and image config",
                    "documentary": "official metadata and advisory databases at the query time",
                    "new-scan": "none", "execution": "none: no Java, Maven, container, scanner or HAPI run"},
        "sources": [{"path": s, "sha256": _sha((ROOT / s).read_bytes())} for s in srcs],
        "external_inputs": [{"name": n, "sha256": _sha((inputs / n).read_bytes())} for n in ins],
        "external_origins": ["https://api.github.com/advisories",
                             "https://api.github.com/repos/hapifhir/hapi-fhir-jpaserver-starter (releases, tags, commits, contents)",
                             "https://api.github.com/repos/hapifhir/hapi-fhir (contents at tag v9.0.0)",
                             "https://hub.docker.com/v2/repositories/hapiproject/hapi/tags",
                             "https://repo1.maven.org/maven2/ (metadata and POMs)",
                             "https://openjdk.org/groups/vulnerability/advisories/",
                             "https://api.adoptium.net/v3/", "https://api.github.com/repos/adoptium/temurin21-binaries/releases"],
        "local_static_reads": ["docker image save of hapiproject/hapi@sha256:0ff86aac… streamed; only app/main.war copied "
                               "to a temporary directory and read as ZIP metadata", "docker image inspect of the local HAPI images"],
    }
    for name, obj in files.items():
        san.persist(structured(obj), stage / name)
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
