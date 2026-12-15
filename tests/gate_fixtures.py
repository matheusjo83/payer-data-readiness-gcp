"""Synthetic fixtures for the preventive security gate tests (A-24a-R3). No Docker, no scanner, no
real image, no real extension, no real vulnerability: identifiers are synthetic (CVE-0000-*)."""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import io
import json
import subprocess
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]

from tools.security import scan_compare as SC  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import sg1_inspect  # noqa: E402
from tools.security.gate.contract import digest  # noqa: E402

NOW = dt.datetime(2026, 12, 14, 12, 0, tzinfo=dt.UTC)


def iso(t: dt.datetime) -> str:
    return t.isoformat().replace("+00:00", "Z")


def policy(trusted: bool = True, **changes) -> dict:
    p = copy.deepcopy(P.load_untrusted(ROOT / P.POLICY_PATH)["policy"])
    for k, v in changes.items():
        cur = p
        parts = k.split("__")
        for x in parts[:-1]:
            cur = cur[x]
        cur[parts[-1]] = v
    return {"policy": p, "trusted": trusted, "ref": "test", "commit": "0" * 40 if trusted else None, "sha256": digest(p)}


# -- image archives ---------------------------------------------------------------------------------
def layer(entries: list[tuple]) -> bytes:
    """entries: (name, kind, payload) with kind file|dir|symlink|hardlink|fifo."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.PAX_FORMAT) as t:
        for name, kind, payload in entries:
            ti = tarfile.TarInfo(name)
            ti.mtime = 0
            if kind == "file":
                data = payload if isinstance(payload, bytes) else str(payload).encode()
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
                continue
            ti.type = {"dir": tarfile.DIRTYPE, "symlink": tarfile.SYMTYPE, "hardlink": tarfile.LNKTYPE, "fifo": tarfile.FIFOTYPE}[kind]
            if kind in ("symlink", "hardlink"):
                ti.linkname = payload
            t.addfile(ti)
    return buf.getvalue()


def image_archive(path: Path, layers: list[bytes], *, user="10001", arch="amd64", diff_ids=None, extra_members=()) -> str:
    """Docker archive (manifest.json); returns the image ID (sha256 of the config)."""
    ids = diff_ids if diff_ids is not None else ["sha256:" + hashlib.sha256(x).hexdigest() for x in layers]
    cfg = json.dumps({"architecture": arch, "os": "linux", "config": {"User": user},
                      "rootfs": {"type": "layers", "diff_ids": ids}}, sort_keys=True).encode()
    cid = hashlib.sha256(cfg).hexdigest()
    with tarfile.open(path, "w") as t:
        def add(name, data):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
        add(f"{cid}.json", cfg)
        names = []
        for i, x in enumerate(layers):
            names.append(f"l{i}/layer.tar")
            add(names[-1], x)
        add("manifest.json", json.dumps([{"Config": f"{cid}.json", "RepoTags": ["synthetic/x:1"], "Layers": names}]).encode())
        for name, data in extra_members:
            add(name, data)
    return "sha256:" + cid


# -- scans ------------------------------------------------------------------------------------------
DB = {"status": {"built": iso(NOW - dt.timedelta(hours=2)), "schemaVersion": "v6.1.10", "from": "https://example.invalid/db.tar.zst",
                 "valid": True}}


def match(cve, pkg, ver, sev, kev=False):
    return {"artifact": {"name": pkg, "version": ver, "type": "binary"}, "matchDetails": [{"type": "cpe-match"}],
            "vulnerability": {"id": cve, "severity": sev, "fix": {"state": "fixed", "versions": ["9"]},
                              "knownExploited": [{"cve": cve}] if kev else [], "cvss": []}, "relatedVulnerabilities": []}


def scan(*matches, db=DB):
    return {"descriptor": {"name": "grype", "version": "0.122.1", "db": copy.deepcopy(db)}, "matches": list(matches)}


def inventory(*arts) -> dict:
    return {"schema": SC.INVENTORY_SCHEMA, "artifacts": list(arts)}


def art(name, *comps) -> dict:
    return {"name": name, "sha256": hashlib.sha256(name.encode()).hexdigest(), "components": [
        {"name": n, "version": v, "cpe": (f"cpe:2.3:a:x:{n}:{v}:*:*:*:*:*:*:*" if v and c else None), "evidence": "synthetic"}
        for n, v, c in comps]}


CLEAN_INV = inventory(art("ext-a", ("libsynth", "1.0", True)))
CONV_TARGET = "f" * 64


def sg1_inputs(inv=CLEAN_INV, compiled=None, conventional=None, scanned=NOW - dt.timedelta(hours=1), compiled_exit=0):
    compiled = compiled if compiled is not None else scan()
    conventional = conventional if conventional is not None else scan()
    scans = {"compiled": sg1_inspect.scan_record("compiled", compiled, target_sha256=sg1_inspect.sbom_sha256(inv), scanned_at=iso(scanned),
                                                 exit_code=compiled_exit),
             "conventional": sg1_inspect.scan_record("conventional", conventional, target_sha256=CONV_TARGET, scanned_at=iso(scanned))}
    return {"inventory": inv, "scans": scans, "results": {"compiled": compiled, "conventional": conventional}}


def run_sg1(pol=None, triage=None, **kw):
    inp = sg1_inputs(**kw)
    return sg1_inspect.check("synthetic", pol=pol or policy(), triage=triage or {}, image_policy={"exceptions": []},
                             conventional_target=CONV_TARGET, now=NOW, **inp), inp


# -- trusted git repository -------------------------------------------------------------------------
def git(d: Path, *a: str) -> str:
    return subprocess.run(["git", "-C", str(d), "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", *a],
                          check=True, capture_output=True, text=True).stdout.strip()


def trusted_repo(d: Path, files: dict[str, str | bytes]) -> str:
    git(d, "init", "-q", "-b", "main")
    for k, v in files.items():
        f = d / k
        f.parent.mkdir(parents=True, exist_ok=True)
        f.write_bytes(v if isinstance(v, bytes) else v.encode())
    git(d, "add", "-A")
    git(d, "commit", "-qm", "trusted")
    return git(d, "rev-parse", "HEAD")


def extension_file(path: Path, *, platform="linux_amd64", duckdb="v0.0.0-synthetic", ext_version="v0.0.1", body=b"synthetic-not-code") -> Path:
    meta = [b"", b"", b"", b"CPP", ext_version.encode(), duckdb.encode(), platform.encode(), b"4"]
    block = b"".join(x.ljust(32, b"\0") for x in meta)
    path.write_bytes(body + block + b"\0" * 256)
    return path


def oci_archive(path: Path, layers: list[bytes], *, user="10001", tamper_layer=False, extra_platform=False) -> dict:
    """OCI layout as written by `docker image save` with the containerd image store: index.json ->
    image index -> manifest -> config -> layers, blobs named by digest. Returns the digests."""
    blobs: dict[str, bytes] = {}

    def put(data: bytes) -> str:
        d = "sha256:" + hashlib.sha256(data).hexdigest()
        blobs[d] = data
        return d
    lds = [put(x) for x in layers]
    cfg = json.dumps({"architecture": "amd64", "os": "linux", "config": {"User": user},
                      "rootfs": {"type": "layers", "diff_ids": lds}}, sort_keys=True).encode()
    cd = put(cfg)
    man = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.manifest.v1+json",
                      "config": {"mediaType": "application/vnd.oci.image.config.v1+json", "digest": cd, "size": len(cfg)},
                      "layers": [{"mediaType": "application/vnd.oci.image.layer.v1.tar", "digest": d, "size": len(blobs[d])} for d in lds]}).encode()
    md = put(man)
    entries = [{"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": md, "size": len(man),
                "platform": {"os": "linux", "architecture": "amd64"}}]
    if extra_platform:  # a platform listed in the index whose blobs are not in the archive
        entries.append({"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": "sha256:" + "7" * 64, "size": 1,
                        "platform": {"os": "linux", "architecture": "arm64"}})
    index = json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json", "manifests": entries}).encode()
    top = put(index)
    with tarfile.open(path, "w") as t:
        def add(name, data):
            ti = tarfile.TarInfo(name)
            ti.size = len(data)
            t.addfile(ti, io.BytesIO(data))
        for d, data in blobs.items():
            if tamper_layer and d == lds[0]:
                data = data[:-1] + bytes([data[-1] ^ 1])
            add("blobs/sha256/" + d.split(":")[1], data)
        add("index.json", json.dumps({"schemaVersion": 2, "mediaType": "application/vnd.oci.image.index.v1+json",
                                      "manifests": [{"mediaType": "application/vnd.oci.image.index.v1+json", "digest": top, "size": len(index)}]}).encode())
        add("manifest.json", json.dumps([{"Config": "blobs/sha256/" + cd.split(":")[1], "RepoTags": ["synthetic/x:1"],
                                          "Layers": ["blobs/sha256/" + d.split(":")[1] for d in lds]}]).encode())
    return {"top": top, "manifest": md, "config": cd}
