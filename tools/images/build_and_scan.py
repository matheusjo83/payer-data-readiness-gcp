#!/usr/bin/env python3
"""Backlog 0.3-06: build the GCP images locally, then an SBOM (Syft) and a vulnerability scan (Grype)
of each image and of the bases it derives from. Free tools only, run as containers pinned by digest.
Nothing is pushed anywhere: publication is a later gate (G-11).

    tools/images/build_and_scan.py <upstream checkout> --work <dir on disk> --out <evidence dir>

Isolation (fourth/fifth brief, local environments): every image this builds is tagged `pdrgcp/*`;
the script stops if such a tag already exists and was not built from this repository's labels; it
never removes images, volumes or containers it did not create (it removes only its own tar files).
Syft runs without network on a `docker save` archive (no docker socket in a container); Grype
downloads its database once, then scans the SBOMs without network.

Upstream is used as a `git archive` export of the pinned commit (upstream.lock): its Dockerfiles for
legacy-db and the gateway base are built unchanged; the pipeline and API images are derived
(runtime/images/*/Dockerfile) and recorded as such.
"""

from __future__ import annotations

import argparse
import collections
import datetime as dt
import gzip
import json
import re
import shutil
import subprocess
import sys
import time
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]
if str(REPO) not in sys.path:
    sys.path.insert(0, str(REPO))
from tools.security.gate import guard  # noqa: E402  preventive security gate (A-24a-R3; doc 45)
TAG = "0.3.0-local"
LABEL = "org.opencontainers.image.source=payer-data-readiness-gcp"
SYFT = "anchore/syft:v1.57.2@sha256:e97e20b6e6d1699c60296b66ab337941724f9bd06ac279d893eda89601fc4b2a"
GRYPE = "anchore/grype:v0.122.1@sha256:661583704a253c0448ed63998b5ea2cd9d5a76ee71eedc4aed439b8ce3e93a1c"
EMAIL = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,}")
SEVERITIES = ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"]


def lock() -> dict:
    return json.loads((REPO / "upstream.lock").read_text())["pinned"]


def sh(cmd: list[str], **kw) -> subprocess.CompletedProcess:
    print("+", " ".join(cmd), flush=True)
    return subprocess.run(cmd, check=True, **kw)


def pull(ref: str, attempts: int = 4) -> None:
    """Registry timeouts are transient here; a pull by digest is idempotent."""
    for attempt in range(attempts):
        try:
            sh(["docker", "pull", "-q", ref])
            return
        except subprocess.CalledProcessError:
            if attempt == attempts - 1:
                raise
            time.sleep(10 * (attempt + 1))


def images(stage: Path) -> list[dict]:
    """What is built or pulled, the base each derives from, and whether it is upstream's own."""
    res = lock()["container_images"]["resolved_2026_12_11"]
    py = f"python:3.12-slim@{res['python:3.12-slim']}"
    pg = f"postgres:16@{res['postgres:16']}"
    hapi = f"hapiproject/hapi:v8.12.0-2@{res['hapiproject/hapi:v8.12.0-2']}"
    return [
        {"name": "python-base", "ref": py, "kind": "upstream base (pinned by digest, lock)"},
        {"name": "postgres-base", "ref": pg, "kind": "upstream base (pinned by digest, upstream and lock)"},
        {"name": "hapi", "ref": hapi, "kind": "upstream image, used as is (pinned by digest, lock)"},
        {"name": "legacy-db", "ref": f"pdrgcp/legacy-db:{TAG}", "kind": "upstream Dockerfile, unchanged",
         "base": "postgres-base", "build": ["--file", str(stage / "legacy_db" / "Dockerfile"), str(stage / "legacy_db")]},
        {"name": "fhir-python-upstream", "ref": f"pdrgcp/fhir-python-upstream:{TAG}",
         "kind": "upstream Dockerfile, unchanged (its FROM python:3.12-slim is by tag upstream)",
         "base": None, "build": ["--file", str(stage / "fhir" / "gateway" / "Dockerfile"), str(stage / "fhir" / "gateway")]},
        {"name": "api", "ref": f"pdrgcp/api:{TAG}", "kind": "derived: upstream gateway/auth code copied in",
         "base": "fhir-python-upstream",
         "build": ["--file", str(REPO / "runtime/images/api/Dockerfile"), "--build-context", f"upstream={stage}", str(REPO)]},
        {"name": "pipeline", "ref": f"pdrgcp/pipeline:{TAG}", "kind": "derived: upstream checkout, requirements, pdr-step (no Java, no Synthea)",
         "base": "python-base",
         "build": ["--file", str(REPO / "runtime/images/pipeline/Dockerfile"), "--build-context", f"upstream={stage}",
                   "--build-arg", f"UPSTREAM_SHA={lock()['commit']}", str(REPO)]},
        {"name": "generator", "ref": f"pdrgcp/generator:{TAG}", "kind": "derived: pipeline + Java + Synthea jar (data generation only)",
         "base": "pipeline",
         "build": ["--file", str(REPO / "runtime/images/generator/Dockerfile"),
                   "--build-arg", f"PIPELINE_IMAGE=pdrgcp/pipeline:{TAG}", str(REPO / "runtime/images/generator")]},
    ]


def export_upstream(up: Path, stage: Path) -> str:
    sha = subprocess.run(["git", "rev-parse", "HEAD"], cwd=up, capture_output=True, text=True, check=True).stdout.strip()
    if sha != lock()["commit"]:
        sys.exit(f"upstream checkout is at {sha}, the lock pins {lock()['commit']}")
    if stage.exists():
        shutil.rmtree(stage)
    stage.mkdir(parents=True)
    arch = subprocess.run(["git", "archive", "--format=tar", sha], cwd=up, capture_output=True, check=True).stdout
    subprocess.run(["tar", "-x", "-C", str(stage)], input=arch, check=True)
    # Upstream's root .dockerignore whitelists only what its airflow/dashboard images need; it
    # would empty the named `upstream` context of the derived images. Removed from the export only
    # (the subdirectory contexts of the unchanged upstream builds never read it).
    (stage / ".dockerignore").unlink(missing_ok=True)
    return sha


def guard_tags(specs: list[dict]) -> None:
    for s in specs:
        if "build" not in s:
            continue
        r = subprocess.run(["docker", "image", "inspect", s["ref"], "--format", "{{json .Config.Labels}}"],
                           capture_output=True, text=True)
        if r.returncode == 0 and "payer-data-readiness-gcp" not in (r.stdout or ""):
            sys.exit(f"{s['ref']} exists and was not built here: refusing to overwrite it")


def verify(specs: list[dict], sha: str) -> None:
    """Pulled images carry the pinned digest; built images carry this repository's label and the
    pinned upstream revision. Stops on any mismatch."""
    for s in specs:
        r = json.loads(subprocess.run(["docker", "image", "inspect", s["ref"]], capture_output=True, text=True,
                                      check=True).stdout)[0]
        if "build" in s:
            labels = r.get("Config", {}).get("Labels") or {}
            if labels.get("org.opencontainers.image.revision") != sha or "payer-data-readiness-gcp" not in str(labels):
                sys.exit(f"{s['ref']}: built image without this repository's label or the pinned revision")
        else:
            digest = s["ref"].split("@", 1)[1]
            if not any(d.endswith("@" + digest) for d in r.get("RepoDigests", [])):
                sys.exit(f"{s['ref']}: the local image does not carry the pinned digest")


def inspect(ref: str) -> dict:
    r = json.loads(subprocess.run(["docker", "image", "inspect", ref], capture_output=True, text=True, check=True).stdout)[0]
    return {"image_id": r["Id"], "repo_digests": r.get("RepoDigests", []), "size_bytes": r["Size"],
            "os_arch": f"{r['Os']}/{r['Architecture']}", "layers": len(r["RootFS"]["Layers"])}


def sbom(ref: str, name: str, work: Path, out: Path) -> Path:
    tar = work / f"{name}.tar"
    sh(["docker", "save", "-o", str(tar), ref])
    try:
        guard.require_tool_image(SYFT, "tool-execution")
        sh(["docker", "run", "--pull=never", "--rm", "--tmpfs", "/tmp:rw,mode=1777", "--network", "none", "-v", f"{work}:/in:ro", "-v", f"{out}:/out",
            "--user", f"{_uid()}", "-e", "SYFT_CHECK_FOR_APP_UPDATE=false", SYFT,
            f"docker-archive:/in/{tar.name}", "-o", f"spdx-json=/out/{name}.spdx.json", "-q"])
    finally:
        tar.unlink(missing_ok=True)
    return out / f"{name}.spdx.json"


def scan(sbom_file: Path, name: str, db: Path) -> dict:
    guard.require_tool_image(GRYPE, "tool-execution")
    r = subprocess.run(["docker", "run", "--pull=never", "--rm", "--tmpfs", "/tmp:rw,mode=1777", "--network", "none", "-v", f"{sbom_file.parent}:/in:ro",
                        "-v", f"{db}:/db", "--user", _uid(), "-e", "GRYPE_DB_CACHE_DIR=/db", "-e", "GRYPE_DB_AUTO_UPDATE=false",
                        "-e", "GRYPE_CHECK_FOR_APP_UPDATE=false", GRYPE, f"sbom:/in/{sbom_file.name}", "-o", "json", "-q"],
                       capture_output=True, text=True, check=True)
    return json.loads(r.stdout)


def _uid() -> str:
    import os
    return f"{os.getuid()}:{os.getgid()}"


def summarize_sbom(doc: dict) -> dict:
    pk = [p for p in doc.get("packages", []) if p.get("SPDXID") != "SPDXRef-DocumentRoot"]
    types, lic = collections.Counter(), collections.Counter()
    for p in pk:
        purl = next((r["referenceLocator"] for r in p.get("externalRefs", []) if r.get("referenceType") == "purl"), "")
        types[purl.split(":", 1)[1].split("/", 1)[0] if purl.startswith("pkg:") else "other"] += 1
        lic[p.get("licenseConcluded") if p.get("licenseConcluded") not in (None, "NOASSERTION") else
            p.get("licenseDeclared") or "NOASSERTION"] += 1
    return {"packages": len(pk), "by_ecosystem": dict(types.most_common()),
            "licenses_top": dict(lic.most_common(12)), "licenses_noassertion": lic.get("NOASSERTION", 0),
            "licenses_distinct": len(lic)}


def summarize_scan(doc: dict) -> dict:
    sev = collections.Counter()
    fix = collections.Counter()
    crit = []
    for m in doc.get("matches", []):
        v = m["vulnerability"]
        s = v.get("severity", "Unknown")
        sev[s] += 1
        if v.get("fix", {}).get("state") == "fixed":
            fix[s] += 1
        if s == "Critical":
            crit.append({"id": v["id"], "package": m["artifact"]["name"], "version": m["artifact"]["version"],
                         "type": m["artifact"]["type"], "fix": v.get("fix", {}).get("versions", [])})
    db = doc.get("descriptor", {}).get("db", {})
    return {"by_severity": {s: sev.get(s, 0) for s in SEVERITIES},
            "fixable_by_severity": {s: fix.get(s, 0) for s in SEVERITIES},
            "critical": sorted(crit, key=lambda c: (c["package"], c["id"])),
            "grype_db_built": (db.get("status") or {}).get("built") if isinstance(db.get("status"), dict) else db.get("built")}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("upstream", type=Path)
    ap.add_argument("--work", type=Path, required=True, help="a directory on disk (image archives are large)")
    ap.add_argument("--out", type=Path, required=True, help="evidence directory")
    ap.add_argument("--skip-build", action="store_true")
    a = ap.parse_args(argv)
    work, out = a.work.resolve(), a.out.resolve()
    work.mkdir(parents=True, exist_ok=True)
    out.mkdir(parents=True, exist_ok=True)
    stage = work / "upstream-export"
    sha = export_upstream(a.upstream.resolve(), stage)
    specs = images(stage)
    guard_tags(specs)
    started = dt.datetime.now(dt.UTC).isoformat(timespec="seconds")
    for s in specs:
        if "build" in s and not a.skip_build:
            # SG2: static Dockerfile analysis plus a build authorization from the trusted policy; blocks otherwise.
            guard.require_build(s["ref"], Path(s["build"][s["build"].index("--file") + 1]).read_text())
            sh(["docker", "buildx", "build", "--load", "--label", LABEL, "--label",
                f"org.opencontainers.image.revision={sha}", "--tag", s["ref"], *s["build"]])
        elif "build" not in s:
            pull(guard.require_pull(s["ref"]))  # analyzed image: pull is not execution; trusted policy only
    for tool in (SYFT, GRYPE):
        pull(guard.require_tool_image(tool, "pull"))
    verify(specs, sha)
    db = work / "grype-db"
    db.mkdir(exist_ok=True)
    guard.require_tool_image(GRYPE, "db-update")  # networked tool run: its own action
    sh(["docker", "run", "--pull=never", "--rm", "--tmpfs", "/tmp:rw,mode=1777", "-v", f"{db}:/db", "--user", _uid(), "-e", "GRYPE_DB_CACHE_DIR=/db",
        "-e", "GRYPE_CHECK_FOR_APP_UPDATE=false", GRYPE, "db", "update"])
    raw = out / "sbom"
    raw.mkdir(exist_ok=True)
    (out / "scan").mkdir(exist_ok=True)
    report = {"schema_version": 1, "generated_at": started, "class": "measured (local build and scan)",
              "upstream": {"commit": sha, "export": "git archive of the pinned commit; its root .dockerignore removed from the export (derived images' named context)"},
              "tools": {"syft": SYFT, "grype": GRYPE}, "images": []}
    for s in specs:
        f = sbom(s["ref"], s["name"], work, raw)
        doc = json.loads(f.read_text())
        g = scan(f, s["name"], db)
        (work / f"{s['name']}.grype.json").write_text(json.dumps(g))
        with gzip.GzipFile(str(out / "scan" / f"{s['name']}.grype.json.gz"), "wb", mtime=0) as dst:
            dst.write(EMAIL.sub("<email-redacted>", json.dumps(g, sort_keys=True)).encode())
        # Package metadata carries maintainers' e-mail addresses (Debian, PyPI): third-party
        # personal data, redacted in the published copy; package names, versions, licences and
        # checksums are untouched. Gzip without a timestamp so the archive is reproducible.
        text = EMAIL.sub("<email-redacted>", f.read_text())
        with gzip.GzipFile(f"{f}.gz", "wb", mtime=0) as dst:
            dst.write(text.encode())
        f.unlink()
        report["images"].append({"name": s["name"], "ref": s["ref"], "kind": s["kind"], "derived_from": s.get("base"),
                                 **inspect(s["ref"]), "sbom": f"sbom/{f.name}.gz", "sbom_summary": summarize_sbom(doc),
                                 "scan": summarize_scan(g)})
    (out / "images-summary.json").write_text(json.dumps(report, indent=2, sort_keys=True) + "\n")
    print(json.dumps({i["name"]: i["scan"]["by_severity"] for i in report["images"]}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
