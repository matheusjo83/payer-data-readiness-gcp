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
from tools.security.gate import coverage as COV  # noqa: E402
from tools.security.gate import observe as OBS  # noqa: E402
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


def committed_state(p: dict) -> str:
    """The two states a committed policy may be in (docs 64 and 66); anything between them raises. `inert`: approvals
    disabled and no tool grant. `run-window`: approvals enabled and exactly the four grants of the pinned scanner, one
    window, ending at most 24 h after the pinned database was built. Which one is committed: `test_policy_1_4_1`."""
    from tools.security.gate.clock import parse_utc
    if p["prebuilt_images"] or p["host_load_approved"] or any(t["actions"] for t in p["tool_authorizations"]):
        raise AssertionError("standing authorization in the committed policy")
    grants, enabled = p["tool_grants"], p["approval"]["enabled"]
    if enabled is False and grants == []:
        return "inert"
    scanner = [t["reference"] for t in p["tool_authorizations"] if t["role"] == "vulnerability-scan"]
    if enabled is not True or [g["reference"] for g in grants] != scanner * 4 or \
            sorted(g["action"] for g in grants) != ["artifact-read", "db-update", "pull", "tool-execution"]:
        raise AssertionError("neither inert nor a complete run window")
    if len({(g["valid_from"], g["valid_until"], g["purpose"]) for g in grants}) != 1:
        raise AssertionError("grants with different windows or purposes")
    db = next(g["db"] for g in grants if g["action"] == "tool-execution")
    if parse_utc(grants[0]["valid_until"]) > parse_utc(db["built"]) + dt.timedelta(hours=24):
        raise AssertionError("grants outlive the database snapshot")
    return "run-window"


# -- run window D (doc 95) and the policies before it, rebuilt from the committed one --------------------------------------------
ADDED_1_5_5 = " 1.5.5 (owner, 2026-12-23; doc 92):"
ADDED_1_5_6 = " 1.5.6 (owner, 2026-12-23; doc 93):"
ADDED_1_5_7 = " 1.5.7 (owner, 2026-12-23; doc 95):"
ADDED_1_5_8 = " 1.5.8 (owner, 2026-12-23; doc 96):"
ADDED_1_5_9 = " 1.5.9 (owner, 2026-12-24; doc 100):"
ADDED_1_5_10 = " 1.5.10 (owner, 2026-12-24; doc 102):"
ADDED_1_5_11 = " 1.5.11 (owner, 2026-12-24; doc 103):"
# the database locator of windows A to D, byte for byte
LOCATOR_D = '{\n  "schema": "pdr.vulnerability-db-locator/1.0",\n  "path": "vulnerability-db_v6.1.11_2026-12-23T00:18:35Z_1798006821.tar.zst",\n  "sha256": "f5ff66784f60a71d5f4137e0f2cbb8b8e53798a3ccbe85f587c7d8de7c7a4b77",\n  "built": "2026-12-23T06:20:21Z",\n  "schema_version": "v6.1.11"\n}\n'
PROBE_RECIPE_V3, PROBE_RECIPE_V4 = ("6af6e1df7c01078850e34a8e02b76dadda6e6f571d029897ac226b4dc52c7506",
                                    "e5ad103f18a95d29eadf2a07730007315ce16f4e9b910e9b2b0561c4fb812ff7")
R1_BUILDS = [{'image': 'pdr-candidate/duckdb-d:1.5.6',
  'dockerfile_sha256': 'a5fd73416f02a395cba955ee29cdce78374c81ddfa56f309b1ac1314685c68ba',
  'reviewed': [{'code': 'indirect', 'line': 9}, {'code': 'pip-hashed', 'line': 14}],
  'reason': 'R1 DuckDB D (ADR 0018, docs 58-60): build stage runs build.sh offline from SG0-verified inputs; runtime installs the built wheel with --require-hashes. '
            'Authorizes the build only, never an execution'}]
R1_PULLS = [{'reference': 'python:3.12-bookworm@sha256:d1f53c761efb83cc3c238a8ee02e85384c7482f2b282fcbc817e5a38e3d55cd7',
  'purpose': 'candidate-base',
  'reason': 'R1 build-stage base (candidates/duckdb-d/Dockerfile line 5); pulled before the build, which then fetches nothing'},
 {'reference': 'python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016',
  'purpose': 'candidate-base',
  'reason': 'R1 runtime base (R1 stays blocked, doc 69); pulled before the build, which then fetches nothing'}]


DB_D = {"sha256": "f5ff66784f60a71d5f4137e0f2cbb8b8e53798a3ccbe85f587c7d8de7c7a4b77", "built": "2026-12-23T06:20:21Z"}
DB_E = {"sha256": "201570a2b35b41bea692b4e9aa0a059a1c0dc154f2cc0e4448985db0d04fe11f", "built": "2026-12-24T06:22:58Z"}


def _open_window(p: dict, start: str, end: str = "2026-12-24T06:20:00Z", db: dict = DB_D) -> None:
    """Put back approvals and the four grants of windows C, D and E, and leave out the three entries of R1."""
    p["approval"]["enabled"] = True
    del p["approval"]["disabled_reason"]
    p["build_authorizations"] = [b for b in p["build_authorizations"] if b not in R1_BUILDS]
    p["pull_authorizations"] = [a for a in p["pull_authorizations"] if a not in R1_PULLS]
    scanner = next(t["reference"] for t in p["tool_authorizations"] if t["role"] == "vulnerability-scan")
    p["tool_grants"] = [{"reference": scanner, "action": a, "purpose": "image-scan", "platform": "linux/amd64",
                         "valid_from": start, "valid_until": end, "network": a in ("pull", "db-update"),
                         "db": dict(db)
                         if a == "tool-execution" else None} for a in ("pull", "db-update", "artifact-read", "tool-execution")]


# the recipe of versions 1 to 3 of the probe (docs 72 and 73), byte for byte: what the tests of the policies up to 1.5.8 build
RECIPE_V3 = (b"FROM cgr.dev/chainguard/python:latest@sha256:e4f5806c31dcca9ad007ed4a938c2631db164e0e8947a20e086607ca772c668f\n"
             b"COPY probe.py inventory.json /opt/probe/\nUSER 10001\n"
             b'ENTRYPOINT ["/usr/bin/python", "-I", "/opt/probe/probe.py"]\n')


def recipe_then(path: Path) -> str:
    """A committed recipe as it was under those policies."""
    return RECIPE_V3.decode() if path.parent.name == "probe-b2" else path.read_text()


def raw_1_5_10() -> dict:
    """Policy 1.5.10 (doc 102), the closed run window E: the committed 1.5.11 with the window put back. `test_policy_1_5_10` checks the digest."""
    p = json.loads((ROOT / P.POLICY_PATH).read_text())
    if p["version"] == "1.5.11":
        p["version"], p["about"] = "1.5.10", p["about"][:p["about"].index(ADDED_1_5_11)]
        _open_window(p, "2026-12-24T11:30:00Z", "2026-12-24T15:00:00Z", DB_E)
    return p


def raw_1_5_9() -> dict:
    """Policy 1.5.9 (doc 100): 1.5.10 without run window E, and with the three entries of R1. `test_policy_1_5_9` checks the digest."""
    p = raw_1_5_10()
    if p["version"] == "1.5.10":
        p["version"], p["about"] = "1.5.9", p["about"][:p["about"].index(ADDED_1_5_10)]
        p["approval"].update(enabled=False, disabled_reason='run window D of policy 1.5.7 is closed (doc 96): the campaign of probe version 3 ended, and R1 stays blocked; a new window needs a new policy and anchor approved by the owner')
        p["tool_grants"] = []
        p["build_authorizations"] = copy.deepcopy(R1_BUILDS) + p["build_authorizations"]
        p["pull_authorizations"] = copy.deepcopy(R1_PULLS) + p["pull_authorizations"]
    return p


def raw_1_5_8() -> dict:
    """Policy 1.5.8 (doc 96): 1.5.9 with the recipe of the probe up to version 3. `test_policy_1_5_8` checks the digest."""
    p = raw_1_5_9()
    if p["version"] == "1.5.9":
        p["version"], p["about"] = "1.5.8", p["about"][:p["about"].index(ADDED_1_5_9)]
        for b in p["build_authorizations"]:
            if b["dockerfile_sha256"] == PROBE_RECIPE_V4:
                b["dockerfile_sha256"] = PROBE_RECIPE_V3
    return p


def raw_1_5_7() -> dict:
    """Policy 1.5.7 (doc 95), the closed run window D: 1.5.8 with the window put back. `test_policy_1_5_7` checks the digest."""
    p = raw_1_5_8()
    if p["version"] == "1.5.8":
        p["version"], p["about"] = "1.5.7", p["about"][:p["about"].index(ADDED_1_5_8)]
        _open_window(p, "2026-12-23T21:45:00Z")
    return p


def raw_1_5_6() -> dict:
    """Policy 1.5.6 (doc 93): 1.5.7 without run window D, and with the three entries of R1 that the window leaves out.
    `test_policy_1_5_6` checks the digest."""
    p = raw_1_5_7()
    if p["version"] == "1.5.7":
        p["version"], p["about"] = "1.5.6", p["about"][:p["about"].index(ADDED_1_5_7)]
        p["approval"].update(enabled=False, disabled_reason='run window C of policy 1.5.5 is closed (doc 93): the campaign of probe version 2 stopped at criterion IS.7, and R1 stays blocked; a new window needs a new policy and anchor approved by the owner')
        p["tool_grants"] = []
        p["build_authorizations"] = copy.deepcopy(R1_BUILDS) + p["build_authorizations"]
        p["pull_authorizations"] = copy.deepcopy(R1_PULLS) + p["pull_authorizations"]
    return p


def raw_1_5_5() -> dict:
    """Policy 1.5.5 (doc 92), the closed run window C: 1.5.6 with approvals and the four grants put back, and without R1's
    three entries. `test_policy_1_5_5` checks the digest."""
    p = raw_1_5_6()
    if p["version"] == "1.5.6":
        p["version"], p["about"] = "1.5.5", p["about"][:p["about"].index(ADDED_1_5_6)]
        _open_window(p, "2026-12-23T20:15:00Z")
    return p


def raw_1_5_4() -> dict:
    """Policy 1.5.4 (doc 78): 1.5.5 without its window, and with the three entries of R1 that the window leaves out.
    `test_policy_1_5_4` checks the digest."""
    p = raw_1_5_5()
    if p["version"] == "1.5.5":
        p["version"], p["about"] = "1.5.4", p["about"][:p["about"].index(ADDED_1_5_5)]
        p["approval"].update(enabled=False, disabled_reason='run window B of policy 1.5.3 is closed (doc 78): the probe campaign ended, and R1 stays blocked; a new window needs a new policy and anchor approved by the owner')
        p["tool_grants"] = []
        p["build_authorizations"] = copy.deepcopy(R1_BUILDS) + p["build_authorizations"]
        p["pull_authorizations"] = copy.deepcopy(R1_PULLS) + p["pull_authorizations"]
    return p


# -- image archives ---------------------------------------------------------------------------------
def layer(entries: list[tuple]) -> bytes:
    """entries: (name, kind, payload) with kind file|dir|symlink|hardlink|fifo, or char|block with the payload
    {major, minor, mode, and any of uid, gid, linkname, pax_headers} (a tar header only: no device is created)."""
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
            ti.type = {"dir": tarfile.DIRTYPE, "symlink": tarfile.SYMTYPE, "hardlink": tarfile.LNKTYPE, "fifo": tarfile.FIFOTYPE,
                       "char": tarfile.CHRTYPE, "block": tarfile.BLKTYPE}[kind]
            if kind in ("char", "block"):
                for k, v in payload.items():
                    setattr(ti, {"major": "devmajor", "minor": "devminor"}.get(k, k), v)
            if kind in ("symlink", "hardlink"):
                ti.linkname = payload
            t.addfile(ti)
    return buf.getvalue()


def image_archive(path: Path, layers: list[bytes], *, user="10001", arch="amd64", diff_ids=None, extra_members=(), raw_config=None) -> str:
    """Docker archive (manifest.json); returns the image ID (sha256 of the config). `raw_config`: bytes or text of the config,
    with `@IDS@` in the place of the layer digests."""
    ids = diff_ids if diff_ids is not None else ["sha256:" + hashlib.sha256(x).hexdigest() for x in layers]
    cfg = json.dumps({"architecture": arch, "os": "linux", "config": {"User": user, "Cmd": ["/app"]},
                      "rootfs": {"type": "layers", "diff_ids": ids}}, sort_keys=True).encode()
    if raw_config is not None:
        cfg = (raw_config if isinstance(raw_config, bytes) else raw_config.encode()).replace(b"@IDS@", json.dumps(ids).encode())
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


ZLIB_BYTES = b"\x7fELF synthetic native library (data, never executed)\0 inflate 1.3.2 Copyright 1995-2026 Mark Adler \0"  # what the gate sees as zlib


def zlib(version="1.3.2") -> dict:
    return {"name": "zlib", "version": version, "cpe": f"cpe:2.3:a:zlib:zlib:{version}:*:*:*:*:*:*:*", "evidence": "synthetic"}


CLEAN_INV = inventory(dict(art("ext-a"), sha256=hashlib.sha256(ZLIB_BYTES).hexdigest(), components=[zlib()]))


CONV_TARGET = "f" * 64


def covered(sbom: dict, db=DB, without=()) -> dict:
    """The answer of a scanner that has data for every canary of `coverage.sbom`, except the names in `without`."""
    cve = {COV._name(i): v[1] for i, v in COV.CANARIES.items()}
    return scan(*(match(cve[c["name"]], c["name"], c["version"], "High") for c in sbom["components"] if c["name"] not in without), db=db)


def is_coverage(target: str) -> bool:
    return target == "sbom:/in/coverage.cdx.json"


def coverage_answer(mount, db=DB, without=()) -> bytes:
    return json.dumps(covered(json.loads((Path(mount) / "coverage.cdx.json").read_text()), db, without)).encode()


def observation(inv: dict, config=CONV_TARGET, libraries=None) -> dict:
    """What `observe.observe` returns for an image with one file of machine code per artifact, `ZLIB_BYTES` unless told otherwise."""
    seen = OBS.libraries_in(ZLIB_BYTES) if libraries is None else libraries
    return {"schema": OBS.SCHEMA, "image_config": config, "files_read": len(inv["artifacts"]), "system_files": 0, "system_id": None,
            "files": [{"path": a["name"], "inside": "", "kind": "native", "sha256": a["sha256"], "libraries": copy.deepcopy(seen)} for a in inv["artifacts"]],
            "artifacts": {a["name"]: a["sha256"] for a in inv["artifacts"]}}


def sg1_inputs(inv=CLEAN_INV, compiled=None, conventional=None, scanned=NOW - dt.timedelta(hours=1), compiled_exit=0):
    compiled = compiled if compiled is not None else scan()
    conventional = conventional if conventional is not None else scan()
    scans = {"compiled": sg1_inspect.scan_record("compiled", compiled, target_sha256=sg1_inspect.sbom_sha256(inv), scanned_at=iso(scanned),
                                                 exit_code=compiled_exit),
             "conventional": sg1_inspect.scan_record("conventional", conventional, target_sha256=CONV_TARGET, scanned_at=iso(scanned))}
    coverage = covered(COV.sbom(inv))
    scans["coverage"] = sg1_inspect.scan_record("coverage", coverage, target_sha256=sg1_inspect.coverage_sha256(inv), scanned_at=iso(scanned))
    return {"inventory": inv, "scans": scans, "results": {"compiled": compiled, "conventional": conventional, "coverage": coverage},
            "observation": observation(inv), "conventional_target_type": "image_config"}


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
    cfg = json.dumps({"architecture": "amd64", "os": "linux", "config": {"User": user, "Cmd": ["/app"]},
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


def docker_exporter_archive(path: Path, layers: list[bytes], *, user="10001", name="docker.io/pdr-candidate/x:1") -> dict:
    """The archive `buildx --output=type=docker,dest=` writes for one platform with the containerd image store (doc 67;
    BuildKit v0.20.2 `exporter/oci`, containerd v2.0.4 `archive/exporter.go`): Docker media types, gzip layers, and
    index.json naming the manifest directly, with no image index. The daemon's image ID is the manifest digest."""
    import gzip
    blobs: dict[str, bytes] = {}

    def put(data: bytes) -> str:
        d = "sha256:" + hashlib.sha256(data).hexdigest()
        blobs[d] = data
        return d
    lds = [put(gzip.compress(x, mtime=0)) for x in layers]
    cfg = json.dumps({"architecture": "amd64", "os": "linux", "config": {"User": user, "Cmd": ["/app"]}, "rootfs": {
        "type": "layers", "diff_ids": ["sha256:" + hashlib.sha256(x).hexdigest() for x in layers]}}, sort_keys=True).encode()
    cd = put(cfg)
    mt = "application/vnd.docker.distribution.manifest.v2+json"
    man = json.dumps({"schemaVersion": 2, "mediaType": mt,
                      "config": {"mediaType": "application/vnd.docker.container.image.v1+json", "digest": cd, "size": len(cfg)},
                      "layers": [{"mediaType": "application/vnd.docker.image.rootfs.diff.tar.gzip", "digest": d, "size": len(blobs[d])}
                                 for d in lds]}).encode()
    md = put(man)
    p = lambda d: "blobs/sha256/" + d.split(":")[1]  # noqa: E731
    with tarfile.open(path, "w") as t:
        for d in ("blobs/", "blobs/sha256/"):
            ti = tarfile.TarInfo(d)
            ti.type = tarfile.DIRTYPE
            t.addfile(ti)
        docs = {p(d): x for d, x in blobs.items()}
        docs["oci-layout"] = b'{"imageLayoutVersion":"1.0.0"}'
        docs["index.json"] = json.dumps({"schemaVersion": 2, "manifests": [{"mediaType": mt, "digest": md, "size": len(man), "annotations": {
            "io.containerd.image.name": name, "org.opencontainers.image.ref.name": name.rsplit(":", 1)[1]}}]}).encode()
        docs["manifest.json"] = json.dumps([{"Config": p(cd), "RepoTags": [name.removeprefix("docker.io/")], "Layers": [p(d) for d in lds]}]).encode()
        for n, x in docs.items():
            ti = tarfile.TarInfo(n)
            ti.size = len(x)
            t.addfile(ti, io.BytesIO(x))
    return {"top": md, "manifest": md, "config": cd, "diff_ids": ["sha256:" + hashlib.sha256(x).hexdigest() for x in layers]}
