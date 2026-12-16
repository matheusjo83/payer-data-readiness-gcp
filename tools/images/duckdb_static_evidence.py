"""A-26 phase 1: publish the complementary static DuckDB extension investigation through safe_publish (doc 51).

    python3 -I tools/images/duckdb_static_evidence.py --inputs DIR --out docs/evidence/a26-duckdb-static [--staging DIR]

Static only. Nothing here runs DuckDB, loads an extension, runs INSTALL/LOAD, a container, a build or a
scanner. It reads:
- the preserved A-24a-R1 scanner output (`v156.grype.json`, `v201.grype.json`: Grype v0.122.1, database
  v6.1.10, 2026-12-14), as historical-measured, not re-run;
- `--inputs`: material collected by read-only public queries and static reads:
  - `duckdb-releases.json`, `ext-<release>-<ext>.cmake`, `extension-pins.json`: official releases and the
    extension commits each release pins;
  - `vcpkg.*.json`, `libpq-*.json`, `vcpkg-ports.json`, `vcpkg-<port>-<commit>.json`, `ci-*.yml`: the
    dependency manifests, overlay ports and vcpkg baselines of the official build process;
  - `extension-host-head.json`: HTTP HEAD metadata of the official and nightly extension hosts;
  - `local-extensions-static.json`: footer, dynamic section, strings and symbol names of the cached
    v1.5.6 `postgres_scanner` and `ducklake` binaries (nothing loaded or executed);
  - `nightly-static.json`, `nightly-gz.sha256`: strings of two nightly builds read from their gzip
    stream (files deleted after the read);
  - `openssl-vulnerabilities.html`, `curl-vuln-2026-12-15.json`, `postgresql-security.html`,
    `croaring.json`, `cisa-kev-current.json`: vendor advisories and KEV at the query time;
  - `duckdb-v*-extension_*.cpp`, `duckdb-python-v1.5.6-pyproject.toml`: the extension signature and
    trust code, and the Python package build definition.

Evidence classes, never mixed: `historical-measured`, `static-measured`, `documentary`, `hypothesis`.
No new scan exists: nothing here is a current vulnerability count. Units are named on every count;
counts with different units are never summed.
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import hashlib
import html
import json
import re
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.images.hapi_static_evidence import structured  # noqa: E402  (A-25 representation standard)

SCHEMA = "pdr.a26-duckdb-static/1.0"
R1 = Path.home() / ".cache/pdr-a24a-runs/r1"

# A-24a-R1 statuses of the 18 Critical (doc 43 §4.2): reused, not re-derived.
R1_STATUS = {
    "CVE-2025-15467": "CONFIRMED", "CVE-2026-31789": "N/A-DEMONSTRATED (platform)",
    "CVE-2026-34182": "N/A-DEMONSTRATED (code absent)", "CVE-2026-63073": "N/A-DEMONSTRATED (code absent)",
    "CVE-2026-75803": "CONFIRMED", "CVE-2026-8924": "CONFIRMED", "CVE-2026-19931": "N/A-DEMONSTRATED (code absent)",
    "CVE-2026-86414": "CONFIRMED", "CVE-2026-11856": "CONFIRMED", "CVE-2026-92388": "CONFIRMED",
    "CVE-2026-8925": "N/A-DEMONSTRATED (code absent)", "CVE-2026-10536": "N/A-DEMONSTRATED (code absent)",
    "CVE-2026-9079": "CONFIRMED", "CVE-2026-87866": "N/A-DEMONSTRATED (code absent)",
    "CVE-2026-18924": "N/A-DEMONSTRATED (code absent)", "CVE-2026-8927": "CONFIRMED", "CVE-2026-8926": "CONFIRMED",
    "CVE-2026-11564": "applicability unknown",
}


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _vt(s: str) -> tuple:
    return tuple(int(x) for x in re.findall(r"\d+", s))


def _text(page: str) -> str:
    return re.sub(r"\s+", " ", html.unescape(re.sub(r"<[^>]+>", " ", page)))


# ---------------------------------------------------------------- vendor advisory parsers (documentary)

def openssl_advisories(page: str) -> list[dict]:
    """Advisories of the openssl-library.org vulnerabilities page with their 3.6 affected ranges."""
    out = []
    for part in re.split(r"(?=CVE-\d{4}-\d+ Severity )", _text(page)):
        m = re.match(r"(CVE-\d{4}-\d+) Severity (\w+) Published at (\d+ \w+ \d{4})", part)
        if not m:
            continue
        r36 = re.findall(r"from 3\.6\.(\d+) before 3\.6\.(\d+)", part[:3000])
        out.append({"id": m.group(1), "vendor_severity": m.group(2), "published": m.group(3),
                    "affected_3_6": [{"from": f"3.6.{a}", "before": f"3.6.{b}"} for a, b in r36]})
    return out


def openssl_affecting(advs: list[dict], version: str) -> list[dict]:
    v = _vt(version)
    return [a for a in advs if any(_vt(r["from"]) <= v < _vt(r["before"]) for r in a["affected_3_6"])]


def curl_affecting(vulns: list[dict], version: str) -> list[dict]:
    """curl docs/vuln.json (OSV): an advisory affects a version listed in `affected[].versions`."""
    out = []
    for v in vulns:
        if any(version in a.get("versions", []) for a in v.get("affected", [])):
            fixed = sorted({e["fixed"] for a in v["affected"] for r in a.get("ranges", []) if r.get("type") == "SEMVER"
                            for e in r["events"] if "fixed" in e}, key=_vt)
            later = [f for f in fixed if _vt(f) > _vt(version)]
            out.append({"id": (v.get("aliases") or [v["id"]])[0], "vendor_severity": v.get("database_specific", {}).get("severity"),
                        "first_fix_after": later[0] if later else None})
    return out


def postgresql_advisories(page: str) -> list[dict]:
    out = []
    for row in re.findall(r"<tr>(.*?)</tr>", page, flags=re.S):
        c = [_text(x).strip() for x in re.findall(r"<t[dh][^>]*>(.*?)</t[dh]>", row, flags=re.S)]
        if len(c) < 5 or not c[0].startswith("CVE-"):
            continue
        f18 = re.search(r"\b18\.(\d+)", c[2])
        score = re.search(r"(\d+\.\d)", c[3])
        out.append({"id": c[0].split()[0], "majors": c[1], "fixed": c[2], "component": c[3].split(" ")[0],
                    "cvss": float(score.group(1)) if score else None, "summary": c[4].replace(" more details", "")[:160],
                    "fixed_18_minor": int(f18.group(1)) if f18 else None})
    return out


def postgresql_affecting(advs: list[dict], minor: int) -> list[dict]:
    return [a for a in advs if a["fixed_18_minor"] is not None and a["fixed_18_minor"] > minor]


# ---------------------------------------------------------------- historical reconciliation

def reconcile(grype: dict, label: str, curl_v: list, ossl: list, pg: list, kev: set) -> dict:
    ms = grype["matches"]
    by = collections.Counter((m["artifact"]["name"], m["artifact"]["version"], m["vulnerability"]["severity"]) for m in ms)
    comps = collections.defaultdict(dict)
    for (n, v, s), c in sorted(by.items()):
        comps[f"{n} {v}"][s] = c
    curl_i = {a: v for v in curl_v for a in v.get("aliases", [])}
    ossl_i = {a["id"]: a for a in ossl}
    pg_i = {a["id"]: a for a in pg}
    crit = []
    for m in ms:
        if m["vulnerability"]["severity"] != "Critical":
            continue
        vid, name, ver = m["vulnerability"]["id"], m["artifact"]["name"], m["artifact"]["version"]
        row = {"id": vid, "component": name, "version": ver, "scanner_severity": "Critical",
               "scanner_fix_versions": m["vulnerability"].get("fix", {}).get("versions", []),
               "kev": vid in kev, "match_type": "CPE (compiled component)"}
        if name == "curl" and vid in curl_i:
            a = curl_affecting([curl_i[vid]], ver)
            row.update({"vendor": "curl", "vendor_severity": curl_i[vid]["database_specific"].get("severity"),
                        "vendor_first_fix_after_version": a[0]["first_fix_after"] if a else None})
        elif name == "openssl" and vid in ossl_i:
            r = [x for x in ossl_i[vid]["affected_3_6"] if _vt(x["from"]) <= _vt(ver) < _vt(x["before"])]
            row.update({"vendor": "OpenSSL", "vendor_severity": ossl_i[vid]["vendor_severity"],
                        "vendor_first_fix_after_version": r[0]["before"] if r else None})
        row["r1_status"] = R1_STATUS.get(vid, "not assessed (not among the 18 of 1.5.6)")
        crit.append(row)
    pg_high = [m["vulnerability"]["id"] for m in ms if m["artifact"]["name"] == "postgresql" and m["vulnerability"]["severity"] == "High"]
    return {
        "artifact": label, "unit": "vulnerability x component match (one per CVE id and component)",
        "matches": len(ms), "by_component_and_severity": dict(comps),
        "critical": sorted(crit, key=lambda r: (r["component"], r["id"])),
        "critical_total": len(crit), "kev_any_severity": sorted({m["vulnerability"]["id"] for m in ms if m["vulnerability"]["id"] in kev}),
        "postgresql_cpe_high_by_vendor_component": dict(collections.Counter((pg_i.get(i) or {"component": "not on the vendor page"})["component"] for i in pg_high)),
    }


def historical(r1: Path, inputs: Path) -> dict:
    curl_v = json.load(open(inputs / "curl-vuln-2026-12-15.json"))
    ossl = openssl_advisories((inputs / "openssl-vulnerabilities.html").read_text(errors="replace"))
    pg = postgresql_advisories((inputs / "postgresql-security.html").read_text(errors="replace"))
    kev_doc = json.load(open(inputs / "cisa-kev-current.json"))
    kev = {v["cveID"] for v in kev_doc["vulnerabilities"]}
    return {
        "class": "historical-measured (A-24a-R1 scanner output, not re-run) joined with documentary vendor data at the query time",
        "scanner": {"tool": "Grype v0.122.1 (digest-pinned)", "database": "v6.1.10, built 2026-12-14", "method": "CycloneDX SBOM of compiled components; CPE match"},
        "kev_catalog": {"version": kev_doc.get("catalogVersion"), "released": kev_doc.get("dateReleased")},
        "results": [reconcile(json.load(open(r1 / "v156.grype.json")), "DuckDB 1.5.6 extensions (httpfs, postgres_scanner, ducklake)", curl_v, ossl, pg, kev),
                    reconcile(json.load(open(r1 / "v201.grype.json")), "DuckDB 2.0.1 extensions (httpfs, postgres_scanner, ducklake)", curl_v, ossl, pg, kev)],
        "other_units_not_summed": {
            "per_artifact_occurrences_scan_compare_1_5_6": {
                "unit": "finding occurrence per extension binary (doc 43 §5); OpenSSL occurrences are counted once per binary that links it",
                "httpfs": {"critical": 18, "high": 61}, "postgres_scanner": {"critical": 5, "high": 30}, "ducklake": {"critical": 0, "high": 0}},
            "without_httpfs": {"unit": "vulnerability x component match, httpfs removed (doc 43 §4.4)",
                               "1.5.6": {"critical": 5, "components": ["openssl 3.6.0 (postgres_scanner)"]},
                               "2.0.1": {"critical": 2, "components": ["openssl 3.6.3 (postgres_scanner)"]}},
            "doc_43_high_61": "curl 31 + OpenSSL 30: the High of httpfs's identified components; the 64 postgresql CPE High (libpq, unidentified by version in the binary) are reported separately",
            "pipeline_images": {"unit": "package catalog matches per image (doc 43 §5)", "baseline_and_candidate": {"critical": 0, "high": 89},
                                "note": "package catalogers do not see compiled components; image counts and extension counts are different units"},
        },
    }


# ---------------------------------------------------------------- components, official artifacts, vendor fixes

def libpq_markers(local: dict) -> dict:
    """Keep the PostgreSQL 18 markers as marker names plus the one message quoted as evidence.

    libpq's option help text ("... OAUTHBEARER authentication ...") is shaped like a bearer
    credential to the sanitizer, which must keep treating it so. The marker is kept by name.
    """
    out = json.loads(json.dumps(local))
    for v in out.values():
        raw = v.pop("libpq_markers", [])
        v["libpq_markers"] = {
            "markers_found": sorted({m for s in raw for m in ("OAUTHBEARER", "libpq-oauth", "scram_client_key") if m in s}),
            "oauth_option_help_text_present": any("PGOAUTHTOKEN" in s for s in raw),
            "quoted": [s for s in raw if "libpq-oauth" in s]}
    return out


def components(inputs: Path) -> dict:
    ports = json.load(open(inputs / "vcpkg-ports.json"))["baselines"]
    b156, b201 = ports["84bab45d415d22042bd0b9081aea57f362da3f35"]["ports"], ports["cd61e1e26a038e82d6550a3ebbe0fbbfe7da78e3"]["ports"]
    lp156, lp201 = json.load(open(inputs / "libpq-318dabb2.json")), json.load(open(inputs / "libpq-8b9d0bbe.json"))
    local = libpq_markers(json.load(open(inputs / "local-extensions-static.json")))
    nightly = json.load(open(inputs / "nightly-static.json"))
    pins = json.load(open(inputs / "extension-pins.json"))["pins"]
    deps = {f.name: json.load(open(f)) for f in sorted(inputs.glob("vcpkg.*.json"))}

    def v(p, k):
        return f"{p[k]['version']}#{p[k]['port_version']}"
    return {
        "class": "static-measured (binary reads) and documentary (manifests, ports) - each row says which",
        "extension_pins": pins,
        "extension_vcpkg_manifests": deps,
        "libpq_overlay_port": {
            "1.5.6 (duckdb-postgres 318dabb2)": {"version": lp156["version"], "default_features": lp156.get("default-features"), "features": sorted(lp156.get("features", {}))},
            "2.0.1 (duckdb-postgres 8b9d0bbe)": {"version": lp201["version"], "default_features": lp201.get("default-features"), "features": sorted(lp201.get("features", {}))},
            "duckdb-postgres main (2026-12-12)": {"version": "18.4"},
        },
        "rows": [
            {"release": "1.5.6", "extension": "httpfs", "component": "OpenSSL", "version": "3.6.0", "label": "M", "evidence": "binary string (A-24a-R1); vcpkg port " + v(b156, "openssl")},
            {"release": "1.5.6", "extension": "httpfs", "component": "curl", "version": "8.17.0", "label": "M", "evidence": "vcpkg build path url-8_17_0 in the binary (A-24a-R1); features non-http + ssl"},
            {"release": "1.5.6", "extension": "httpfs", "component": "zlib", "version": "1.3.1", "label": "M", "evidence": "binary string 'inflate 1.3.1' (A-24a-R1)"},
            {"release": "1.5.6", "extension": "httpfs", "component": "brotli / zstd", "version": f"{b156['brotli']['version']} / {b156['zstd']['version']}", "label": "E", "evidence": "vcpkg port versions at the baseline; symbols only"},
            {"release": "1.5.6", "extension": "postgres_scanner", "component": "OpenSSL", "version": "3.6.0", "label": "M", "evidence": "binary strings: " + "; ".join(local["postgres_scanner"]["openssl_strings"])},
            {"release": "1.5.6", "extension": "postgres_scanner", "component": "libpq", "version": "18.3", "label": "I",
             "evidence": "major 18 measured (string 'no OAuth flows are available (try installing the libpq-oauth package)', a PostgreSQL 18 message); minor 18.3 only from the official overlay port; the binary carries no version string"},
            {"release": "1.5.6", "extension": "postgres_scanner", "component": "lz4 / zlib", "version": f"{b156['lz4']['version']} / {b156['zlib']['version']}", "label": "E", "evidence": "libpq default features lz4, openssl, zlib; vcpkg port versions"},
            {"release": "1.5.6", "extension": "ducklake", "component": "CRoaring", "version": b156["roaring"]["version"], "label": "I",
             "evidence": "CRoaring symbols in the binary (" + ", ".join(local["ducklake"]["croaring_symbols"]) + "); no version string; version from the vcpkg port at the baseline"},
            {"release": "2.0.1", "extension": "httpfs", "component": "OpenSSL", "version": "3.6.3", "label": "M",
             "evidence": "strings of the nightly v2.0.1 httpfs build of 2026-11-27: " + "; ".join(nightly["v2.0.1-httpfs.gz"]["openssl"]) + "; release build: vcpkg port " + v(b201, "openssl")},
            {"release": "2.0.1", "extension": "httpfs", "component": "curl", "version": "8.21.0", "label": "M", "evidence": "nightly build path " + "; ".join(nightly["v2.0.1-httpfs.gz"]["curl"])},
            {"release": "2.0.1", "extension": "httpfs", "component": "zlib", "version": "1.3.2", "label": "M", "evidence": "nightly string " + "; ".join(x.strip() for x in nightly["v2.0.1-httpfs.gz"]["zlib"])},
            {"release": "2.0.1", "extension": "postgres_scanner", "component": "libpq", "version": lp201["version"], "label": "I", "evidence": "official overlay port at the pinned commit 8b9d0bbe"},
            {"release": "2.0.1", "extension": "ducklake", "component": "CRoaring", "version": b201["roaring"]["version"], "label": "I", "evidence": "vcpkg port at baseline cd61e1e2"},
        ],
        "local_binaries_1_5_6": local,
        "nightly_reads": {"files": nightly, "note": "nightly builds are not release artifacts; read only to learn which component versions the current official pipeline produces"},
        "statically_linked": "readelf NEEDED lists only system libraries (libc, libstdc++, libm, libgcc_s, libdl, libpthread, ld-linux): OpenSSL, libpq, curl and CRoaring are compiled in, invisible to package catalogers",
    }


def official(inputs: Path) -> dict:
    rel = json.load(open(inputs / "duckdb-releases.json"))
    return {
        "class": "documentary at the query time",
        "duckdb_releases": [{"tag": r["tag_name"], "published": r["published_at"], "target": r.get("target_commitish")} for r in rel],
        "latest_release": rel[0]["tag_name"], "release_after_2_0_1": False, "release_1_5_7": any(r["tag_name"] == "v1.5.7" for r in rel),
        "extension_host_head": json.load(open(inputs / "extension-host-head.json")),
        "ci_tools_and_vcpkg": json.load(open(inputs / "vcpkg-ports.json")),
        "conclusion": ("No official signed extension build for any release carries OpenSSL >= 3.6.4 or curl >= 8.23.0. "
                       "The 1.5.6 release extensions were last modified on 2026-09-27; the 2.0.1 ones on 2026-11-19. "
                       "The newest nightly 2.0.1 httpfs (2026-11-27) still carries OpenSSL 3.6.3 and curl 8.21.0. "
                       "The official vcpkg baselines (84bab45d for v1.5, cd61e1e2 for v2.0) have not moved."),
    }


def vendor_fixes(inputs: Path) -> dict:
    ossl = openssl_advisories((inputs / "openssl-vulnerabilities.html").read_text(errors="replace"))
    curl_v = json.load(open(inputs / "curl-vuln-2026-12-15.json"))
    pg = postgresql_advisories((inputs / "postgresql-security.html").read_text(errors="replace"))
    kev = {v["cveID"] for v in json.load(open(inputs / "cisa-kev-current.json"))["vulnerabilities"]}
    cro = json.load(open(inputs / "croaring.json"))

    def summ(items, sev_key="vendor_severity"):
        return {"advisories": len(items), "by_vendor_severity": dict(collections.Counter(i[sev_key] for i in items))}
    o = {v: summ(openssl_affecting(ossl, v)) for v in ("3.6.0", "3.6.3", "3.6.4", "3.6.5")}
    c = {v: summ(curl_affecting(curl_v, v)) for v in ("8.17.0", "8.21.0", "8.23.0", "8.24.0")}
    p = {}
    for minor in (3, 4, 7):
        a = postgresql_affecting(pg, minor)
        client = [x for x in a if x["component"] == "client"]
        p[f"18.{minor}"] = {"advisories_all_components": len(a), "client_component": len(client),
                            "client_max_cvss": max((x["cvss"] for x in client if x["cvss"]), default=None),
                            "client_advisories": [{k: x[k] for k in ("id", "fixed", "cvss", "summary")} for x in client]}
    all_ids = {a["id"] for a in ossl} | {x["id"] for x in pg} | {a for v in curl_v for a in v.get("aliases", [])}
    return {
        "class": "documentary at the query time (vendor advisory sources); not a scan, not a VEX",
        "unit": "vendor advisory affecting the version (vendor severity, not scanner severity)",
        "openssl": {"source": "https://openssl-library.org/news/vulnerabilities/", "advisories_parsed": len(ossl),
                    "latest_3_6": "3.6.5 (2026-09-29)", "affecting": o},
        "curl": {"source": "https://curl.se/docs/vuln.json", "entries": len(curl_v), "latest": "8.24.0 (2026-12-09)",
                 "affecting": c, "unchanged_since_r1": "same 258 entry ids as the A-24a-R1 copy"},
        "postgresql_libpq": {"source": "https://www.postgresql.org/support/security/", "latest_18": "18.7",
                             "affecting": p, "note": "the vendor 'client' component covers libpq and client programs; core server and contrib issues do not run inside a libpq client, which postgres_scanner is [H]"},
        "croaring": cro,
        "kev": {"catalog": "CISA KEV 2026.12.15", "hits_among_vendor_ids": sorted(all_ids & kev)},
        "minimum_versions_without_known_vendor_advisories": {
            "openssl_3_6": "3.6.5", "curl": "8.24.0", "libpq": "18.7", "croaring": "no advisory known at any version",
            "zlib": "1.3.2 (no advisory against 1.3.1 is in the A-24a-R1 Critical/High set; 1 Medium matched 1.3.1)"},
        "scanner_minimums_for_the_historical_critical": {"openssl": "3.6.4", "curl": "8.23.0",
                                                         "note": "from Grype fix versions of the A-24a-R1 Critical; a scanner with a newer database may require more"},
    }


# ---------------------------------------------------------------- signing and trust (documentary)

def signing(inputs: Path) -> dict:
    def keys(f):
        t = (inputs / f).read_text()
        a, b = t.find("public_keys[] = {"), t.find("community_public_keys[] = {")
        return {"core": t[a:b].count("BEGIN PUBLIC KEY"), "community": t[b:].count("BEGIN PUBLIC KEY")}
    l201 = (inputs / "duckdb-v2.0.1-extension_load.cpp").read_text()
    l156 = (inputs / "duckdb-v1.5.6-extension_load.cpp").read_text()
    rm = (inputs / "duckdb-v2.0.1-extension_repository_manager.cpp").read_text()
    pp = (inputs / "duckdb-python-v1.5.6-pyproject.toml").read_text()
    local = json.load(open(inputs / "local-extensions-static.json"))
    return {
        "class": "documentary (DuckDB source at the release tags) and static-measured (footers of local files)",
        "footer_format": "last 512 bytes: 8 fields of 32 bytes read in reverse order (magic '4', platform, DuckDB or C API version, extension version, ABI type) and a 256-byte RSA signature over a SHA-256 of the file segments",
        "compiled_in_public_keys": {"1.5.6": keys("duckdb-v1.5.6-extension_helper.cpp"), "2.0.1": keys("duckdb-v2.0.1-extension_helper.cpp")},
        "allow_unsigned_extensions": {"1.5.6": "AllowUnsignedExtensions" in l156 or "allow_unsigned" in l156, "2.0.1": "AllowUnsignedExtensionsSetting" in l201},
        "user_provided_repository_keys": {
            "1.5.6": "USER_PROVIDED" in l156, "2.0.1": "USER_PROVIDED" in l201 and "IsValidRSA2048PublicKey" in rm,
            "2.0.1_rules": ["a repository may declare RSA-2048 public keys; they are trusted only for extensions loaded explicitly FROM that repository",
                            "a bare LOAD and autoloading trust only the compiled-in core (and, if allowed, community) keys",
                            "allow_extension_repositories: hosts | allowed | hosts_only | forbidden; 'forbidden' distrusts user repositories entirely",
                            "the repository metadata must be fetched over https with verification; a setting that disables verification is refused"]},
        "python_package_build_1_5_6": {"repository": "duckdb/duckdb-python v1.5.6 (802a345b), submodule external/duckdb at 069cc9f9",
                                       "build_extensions": re.search(r'BUILD_EXTENSIONS = "([^"]+)"', pp).group(1),
                                       "note": "extensions compiled into the package are not loaded from files, so the load-time signature check does not apply to them [D]"},
        "local_footers": {k: {"footer": v["footer"], "signature_bytes_nonzero": v["signature_bytes_nonzero"]} for k, v in local.items()},
        "signature_verification": "pending [P]: presence of a non-zero signature is not verification; verifying needs the compiled-in keys and DuckDB's segment hashing, outside this static step",
        "trust_notions_distinguished": {
            "official DuckDB signature": "RSA signature by DuckDB's core key; checked by DuckDB at LOAD; proves DuckDB built and published the file",
            "self-signed artifact": "a signature by a key we would hold; on 1.5.6 no mechanism trusts it; on 2.0.1 only via a user-provided repository and an explicit FROM; creating such a key is a separate human decision",
            "Security Gate authorization": "SG0-SG5 decision over a hash-identified artifact; says nothing about who built the file and is not checked by DuckDB at LOAD",
            "hash integrity": "a SHA-256 recorded and compared; proves the bytes did not change since recording, not their origin or safety"},
        "not_done": ["allow_unsigned_extensions not enabled or proposed as automatic", "no key created", "no INSTALL or LOAD", "no runtime configuration changed"],
    }


# ---------------------------------------------------------------- alternatives, compatibility, families

ALTERNATIVES = [
    {"id": "A", "name": "Stay on 1.5.6 with corrected official extensions", "viability": "not available [M]",
     "why": "the official 1.5.6 extensions were last modified 2026-09-27 and the v1.5 CI line keeps vcpkg 84bab45d (OpenSSL 3.6.0, curl 8.17.0)",
     "critical_expected": "18 (unchanged)", "trust": "official signature", "equivalence": "full (no change)", "decision_needed": "none; only monitoring"},
    {"id": "B", "name": "Later official release (2.0.1 or a future 2.0.x)", "viability": "blocked today [M]; possible in the future [H]",
     "why": "2.0.1 keeps OpenSSL 3.6.3 and curl 8.21.0: 11 Critical in the same database; a newer official build would also leave the upstream pin duckdb==1.5.6",
     "critical_expected": "11 for 2.0.1 [M]; unknown for a future build [P]", "trust": "official signature",
     "equivalence": "a major version change: DuckLake catalog format, dbt-duckdb 1.11.0 and Splink 5.0.0 compatibility and every A-23 row must be re-proven [P]",
     "decision_needed": "owner decision to deviate from the upstream DuckDB pin"},
    {"id": "C", "name": "Reproducible rebuild of the three extensions at their pinned commits with fixed dependencies",
     "viability": "technically feasible [H]; blocked by trust on 1.5.6 [D]",
     "why": "same source commits (httpfs 4bc690db, postgres_scanner 318dabb2, ducklake ac7595b0); vcpkg release 2026.10.16 has OpenSSL 3.6.5 and curl 8.23.0, an overlay can give curl 8.24.0 and libpq 18.7",
     "critical_expected": "0 for the historical Critical by scanner fix versions [H]; a new scan decides [P]",
     "trust": "not DuckDB-signed: DuckDB 1.5.6 loads it only with allow_unsigned_extensions",
     "equivalence": "same extension and DuckDB source; dependency behaviour changes only by patch releases [H]",
     "decision_needed": "a separate human decision on a material trust change (allow_unsigned_extensions is not equivalent to a signature); not proposed as automatic"},
    {"id": "D", "name": "Rebuild DuckDB 1.5.6 (Python package) with the three extensions compiled in, dependencies fixed",
     "viability": "technically feasible [H]; the build path exists in the official sources [D]",
     "why": "duckdb-python v1.5.6 builds DuckDB 069cc9f9 with BUILD_EXTENSIONS; the extension configs of the release pin the same commits; compiled-in extensions are not loaded from files",
     "critical_expected": "0 for the historical Critical by scanner fix versions [H]; a new scan decides [P]",
     "trust": "no extension signature involved; integrity and origin come from our reproducible build, its provenance and the Security Gate (not equivalent to DuckDB's signature)",
     "equivalence": "same DuckDB and extension source; version string 1.5.6; must be re-proven against A-23 [P]",
     "decision_needed": "owner approval of a self-built DuckDB package in the pipeline image (build provenance replaces the vendor signature)"},
    {"id": "E", "name": "Selective substitution (rebuild only httpfs, keep official postgres_scanner and ducklake)",
     "viability": "insufficient [M]",
     "why": "postgres_scanner alone keeps OpenSSL 3.6.0: 5 Critical on 1.5.6 (2 CONFIRMED); ducklake needs postgres_scanner for the PostgreSQL catalog",
     "critical_expected": "5 [M]", "trust": "mixed", "equivalence": "-", "decision_needed": "-"},
    {"id": "F", "name": "Architectural contingency: data path through a mounted filesystem (Cloud Storage FUSE volume mount) instead of httpfs",
     "viability": "partial [M]; changes the data path [D]",
     "why": "removes httpfs and its 13 curl Critical, but postgres_scanner still carries OpenSSL 3.6.0 (5 Critical); ADR 0004 keeps the Cloud Storage FUSE volume mount as the fallback data path and S-01 measured httpfs only",
     "critical_expected": "5 on 1.5.6, 2 on 2.0.1 [M]", "trust": "official signature for the remaining extensions",
     "equivalence": "different storage semantics (multipart, listing consistency, caching); its own spike needed [P]",
     "decision_needed": "an architecture decision (ADR 0004 data path) and still a remediation of postgres_scanner"},
]

MATRIX = {
    "labels": {"M": "measured", "H-M": "hypothesis supported by measurement", "D": "documentary", "E": "estimate", "P": "pending", "B": "blocked"},
    "criteria": ["zero Critical expected", "trust without allow_unsigned_extensions", "upstream pin 1.5.6 kept",
                 "functional equivalence risk", "storage path unchanged", "effort", "decision needed"],
    "rows": {
        "A": ["no [M]", "yes [D]", "yes [D]", "none [M]", "yes [D]", "none", "none"],
        "B": ["no for 2.0.1 [M]; future [P]", "yes [D]", "no [D]", "high [H-M]", "yes [D]", "medium [E]", "deviation from upstream pin"],
        "C": ["yes for the historical set [H-M]", "no on 1.5.6 [D]", "yes [D]", "low [H-M]", "yes [D]", "medium [E]", "trust change (separate)"],
        "D": ["yes for the historical set [H-M]", "yes: no extension load [D]", "yes [D]", "low to medium [H-M]", "yes [D]", "high [E]", "self-built DuckDB package"],
        "E": ["no: 5 [M]", "mixed [D]", "yes [D]", "low [H-M]", "yes [D]", "low [E]", "-"],
        "F": ["no: 5 [M]", "yes [D]", "yes [D]", "medium to high [H-M]", "no [D]", "high [E]", "ADR 0004 data path"],
    },
    "recommendation": {"main": "D", "contingency": "C, only after a separate human trust decision; B is monitored as a trigger for re-evaluation"},
}

COMPAT_ROWS = [
    ("INV-03", "DuckDB / DuckLake: snapshots, time travel, catalog in PostgreSQL", "same source, same version [H]", "same source; extension loaded unsigned [H]", "major version: catalog migration risk [P]"),
    ("INV-01/02", "CDC (wal2json) and watermarks", "not touched by the extensions [D]", "idem", "idem; DuckDB 2.0 SQL changes [P]"),
    ("INV-04", "dbt (dbt-duckdb 1.11.0)", "package version 1.5.6 kept [H]", "idem", "dbt-duckdb support of 2.0 [P]"),
    ("INV-05", "Splink 5.0.0", "same [H]", "same [H]", "[P]"),
    ("INV-08/09", "SQL on FHIR views", "same [H]", "same [H]", "[P]"),
    ("INV-19/20", "incremental processing, deduplication, replay", "same [H]", "same [H]", "[P]"),
    ("types/Parquet", "types and Parquet I/O (core, not an extension)", "core unchanged [D]", "unchanged [D]", "[P]"),
    ("FHIR publication", "HAPI publication path (blocked, A-25)", "not affected [D]", "not affected [D]", "not affected [D]"),
]

STORAGE = {
    "gcs_via_httpfs": "S-01 measured httpfs with short-lived bearer tokens (no HMAC): reads, writes, multipart, token expiry and renewal, orphan multipart uploads; the same httpfs source keeps that behaviour [H] and S-01's cases form the regression set",
    "s3_azure": "not used by the GCP pipeline; the AWS and Azure implementations keep their own decisions (provider-neutral EEF); nothing here changes them",
    "credential_handling": "short-lived tokens only; no HMAC or permanent key; S-01 finding on DuckDB 1.5.6 HTTP logging must be re-checked on the rebuilt artifact",
    "network": "no NAT and no public IP kept; extensions pre-packaged in the image (D: compiled in), never INSTALLed at run time; autoinstall_known_extensions off",
    "retries_orphans": "retry and orphan behaviour come from httpfs source, unchanged in C and D [H]; S-01 cases 16-17 re-run in controlled validation",
}

FAMILIES = {
    "units": "each family keeps its own unit; counts are never summed across families",
    "families": [
        {"family": "DuckDB extensions", "doc": "43, 51", "historical_critical": "1.5.6: 18 vulnerability x component matches (13 curl, 5 OpenSSL); 2.0.1: 11", "kev": "none",
         "recommendation": "D: rebuild DuckDB 1.5.6 with the pinned extensions compiled in and fixed dependencies", "contingency": "C after a separate trust decision"},
        {"family": "Synthea generator", "doc": "49", "historical_critical": "17 matches = 5 advisories over 10 components; FreeMarker 2.3.31 Critical found statically", "kev": "none",
         "recommendation": "C: rebuild the pinned tag with commons-text >= 1.10.0, FreeMarker >= 2.3.35, HAPI libraries >= 8.10.3", "contingency": "doc 49"},
        {"family": "HAPI FHIR Server", "doc": "50, ADR 0016", "historical_critical": "upstream v8.12.0-2: 11 (KEV libbrotli1); rc2: 2 (spring-webmvc 6.2.19)", "kev": "libbrotli1 (v8.12.0-2 base image)",
         "recommendation": "HAPI 9 line as candidate (ADR 0016), then D2: rebuild of starter f92bae72 with Tomcat >= 11.0.25, no OTel agent, fixed JRE", "contingency": "doc 50"},
    ],
    "common_dependencies": [
        "compiled-in or shaded components invisible to package catalogers (OpenSSL/curl/libpq/CRoaring in extensions; fat-jar and WAR contents in Synthea and HAPI)",
        "a JRE in two families (generator openjdk-21 21.0.13.1 Debian package, still to assess; HAPI Temurin 21.0.12.1 with OpenJDK advisories of 2026-10)",
        "version identity read from binaries rather than from metadata",
        "vendor-advisory checks with recorded query times",
        "reproducible rebuilds from pinned sources with only dependency versions raised",
        "Security Gate SG0-SG5 with signed authorizations (SIGN.R, SIGN.3) before any real build or scan",
        "regression and equivalence against the A-23 matrix",
    ],
}


def superseded() -> dict:
    p = "tools/images/archive_inventory.py"
    return {"schema": SCHEMA, "sources": [{
        "path": p, "recorded_in": "docs/evidence/a25-hapi-static/provenance.json",
        "recorded_sha256": "3f9a7b7d03c3e518b1ccb5183df05e1e9e25a8e9bdc6e306df0757798d645e82",
        "current_sha256": _sha((ROOT / p).read_bytes()),
        "reason": "A-26 phase 1: fail-closed entry identity (duplicate, ambiguous and unsafe names) before any content is read; limits and outputs otherwise unchanged",
        "historical_evidence": "not republished; A-25 outputs were produced by the recorded version"}]}


def build(stage: Path, san, inputs: Path, r1: Path) -> None:
    files = {
        "historical-reconciliation.json": historical(r1, inputs),
        "components.json": components(inputs),
        "official-artifacts.json": official(inputs),
        "vendor-fixes.json": vendor_fixes(inputs),
        "signing-trust.json": signing(inputs),
        "alternatives.json": {"class": "analysis with labelled evidence", "alternatives": ALTERNATIVES, "decision_matrix": MATRIX},
        "compatibility.json": {"class": "hypothesis per alternative; measured only where A-23 or S-01 measured",
                               "columns": ["A-23 row", "function", "D", "C", "B"],
                               "rows": [list(r) for r in COMPAT_ROWS], "storage_and_network": STORAGE},
        "families.json": FAMILIES,
        "superseded-sources.json": superseded(),
    }
    srcs = ["tools/images/duckdb_static_evidence.py", "tools/images/hapi_static_evidence.py",
            "tools/images/archive_inventory.py", "docs/43-a24a-security-investigation.md"]
    ins = sorted(p.relative_to(inputs).as_posix() for p in inputs.rglob("*") if p.is_file())
    files["provenance.json"] = {
        "schema": SCHEMA, "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
        "classes": {"historical-measured": "A-24a-R1 Grype output of 2026-12-14, preserved outside the repository; not re-run",
                    "static-measured": "bytes, footers, dynamic sections, strings and symbol names of local cached extensions and of two nightly gzip streams",
                    "documentary": "official releases, manifests, ports, source code and vendor advisories at the query time",
                    "new-scan": "none", "execution": "none: no DuckDB, INSTALL, LOAD, build, container or scanner"},
        "sources": [{"path": s, "sha256": _sha((ROOT / s).read_bytes())} for s in srcs],
        "historical_inputs": [{"name": n, "sha256": _sha((r1 / n).read_bytes())} for n in ("v156.grype.json", "v201.grype.json")],
        "external_inputs": [{"name": n, "sha256": _sha((inputs / n).read_bytes())} for n in ins],
        "external_origins": ["https://api.github.com/repos/duckdb/duckdb (releases, contents at v1.5.6 and v2.0.1)",
                             "https://api.github.com/repos/duckdb/duckdb-python (contents at v1.5.6)",
                             "https://api.github.com/repos/duckdb/{duckdb-httpfs,duckdb-postgres,ducklake} (contents at pinned commits)",
                             "https://api.github.com/repos/duckdb/extension-ci-tools (branches v1.5-variegata, v2.0-cyanoptera)",
                             "https://api.github.com/repos/microsoft/vcpkg (ports at baselines, releases)",
                             "http://extensions.duckdb.org and http://nightly-extensions.duckdb.org (HEAD; two nightly gzip downloads read and deleted)",
                             "https://openssl-library.org/news/vulnerabilities/", "https://curl.se/docs/vuln.json",
                             "https://www.postgresql.org/support/security/", "https://api.github.com/repos/RoaringBitmap/CRoaring",
                             "https://services.nvd.nist.gov/rest/json/cves/2.0", "https://www.cisa.gov/known-exploited-vulnerabilities-catalog"],
    }
    for name, obj in files.items():
        san.persist(structured(obj), stage / name)
    san.persist({"sanitization": san.report(), "note": "counts per kind only"}, stage / "SANITIZATION-REPORT.json")
    entries = [{"path": f.name, "bytes": f.stat().st_size, "sha256": _sha(f.read_bytes())} for f in sorted(stage.iterdir())]
    (stage / "MANIFEST.json").write_text(json.dumps({"schema": SCHEMA, "entries": entries}, indent=1, sort_keys=True) + "\n")


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--inputs", type=Path, required=True)
    ap.add_argument("--r1", type=Path, default=R1)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--staging", type=Path)
    a = ap.parse_args(argv)
    from tools.security import safe_publish as SP
    from tools.security.evidence_sanitizer import EvidenceSanitizer
    san = EvidenceSanitizer()
    res = SP.publish(lambda stage: build(stage, san, a.inputs, a.r1), a.out, san, staging_root=a.staging)
    print(json.dumps({"files": res["files"], "bytes": res["bytes"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
