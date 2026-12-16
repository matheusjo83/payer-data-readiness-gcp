"""Publish the A24A-SIGN.2 evidence through safe_publish (doc 48 §11). pdr: security-relevant

    python3 tools/security/gate/evidence_sign.py --out docs/evidence/a24a-sign2 [--staging DIR]

`docs/evidence/a24a-sign1/` was produced by this script at 00a0fde (contract 1.0) and is kept as published;
from SIGN.2 on the script produces the SIGN.2 evidence (contract 1.1, trust configuration 1.1, stage records,
rollback state, protected verifier, OCI resolver, tool grants). `docs/evidence/a24a-sign2/` is kept as published
(contract 1.1); from A24A-SIGN.R on the synthetic records follow contract 1.2 (`artifact.build`, SG1 and SG2
subjects; doc 55), so a new run is a new evidence set, never a rewrite of the published one.

Evidence classes, never mixed:
- `crypto-local`: SSHSIG sign/verify with **disposable** Ed25519 keys in an isolated temporary directory (no
  ~/.ssh, no SSH_AUTH_SOCK, temporary HOME), principal `*.invalid`, a **test** trust configuration with its
  rollback state; the pinned ssh-keygen is the system file, checked by hash and run from its descriptor; keys
  are deleted before publication and no key or signature is published (codes and hashes only);
- `static`: gate, policy, contract and verifier identities; production locations (all absent);
- `simulated`: OCI identity resolution on synthetic Engine API documents, the isolated verifier entry run
  from a temporary copy (no trust root), production guard decisions, tool grants (no docker, no image);
- `operational-validation`: none; `real-approvals`: none; `functional`: none.
Reuses tools/security/safe_publish.py (sanitization, MANIFEST.json).
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import json
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.security.gate import CONTRACT, IMPLEMENTATION_VERSION  # noqa: E402
from tools.security.gate import authorization as A  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate import guard  # noqa: E402
from tools.security.gate import oci_identity as O  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import rollback as R  # noqa: E402
from tools.security.gate import sg4_approval  # noqa: E402
from tools.security.gate import strictjson as SJ  # noqa: E402
from tools.security.gate import trust as T  # noqa: E402
from tools.security.gate import verifier as V  # noqa: E402
from tools.security.gate.contract import GateBlocked, canonical, digest  # noqa: E402

SCHEMA = "pdr.security-gate-evidence/1.0"
NOW = dt.datetime(2026, 12, 14, 12, 0, tzinfo=dt.UTC)  # fixed synthetic instant (deterministic records)
ID = "sha256:" + "a" * 64
MANIFEST_D = "sha256:" + "c" * 64
CONFIG_D = "sha256:" + "d" * 64
PRINCIPAL = "owner@pdr-evidence.invalid"


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _env(home: str) -> dict:
    return {"PATH": "/usr/bin:/bin", "HOME": home, "LANG": "C", "LC_ALL": "C"}


LAYERS = ["sha256:" + "7" * 64]
BUILD = {"image": "synthetic/app:1", "dockerfile_sha256": "b" * 64}


def _file_sha(path: str) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _stage(stage: str, pol: dict, evidence: dict, status: str = "pass") -> bytes:
    return SJ.canonical({"stage": stage, "status": status, "reasons": [] if status == "pass" else [{"code": "synthetic_failure", "detail": ""}],
                         "evidence": evidence, "policy": {"version": pol["policy"]["version"], "sha256": pol["sha256"]}})


def _fixture(pol_doc: dict, *, sg2_status: str = "pass") -> tuple[dict, dict, bytes]:
    pol_doc = json.loads(json.dumps(pol_doc))
    pol_doc["approval"]["enabled"] = True  # synthetic copy only; the committed policy stays disabled
    pol_doc["build_authorizations"] = [dict(BUILD, reviewed=[])]  # synthetic copy only (SIGN.R: SG2 binds to it)
    pol = {"policy": pol_doc, "trusted": True, "pinned": True, "ref": "synthetic", "commit": "0" * 40, "sha256": digest(pol_doc)}
    db = {"status": {"built": C.fmt_utc(NOW - dt.timedelta(hours=2)), "schemaVersion": "v6.1.10", "from": "https://example.invalid/db",
                     "valid": True}}
    scan = json.dumps({"descriptor": {"name": "grype", "version": "0.122.1", "db": db}, "matches": []}).encode()
    plat = {"os": "linux", "architecture": "amd64", "variant": None}
    result = hashlib.sha256(canonical(json.loads(scan))).hexdigest()
    sg1 = {"compiled_sbom_sha256": "f" * 64,
           "subject": {"artifacts_sha256": [], "scans": {"compiled": {"target": {"type": "compiled_sbom", "sha256": "f" * 64}, "result_sha256": result},
                                                         "conventional": {"target": {"type": "image_config", "sha256": CONFIG_D.split(":", 1)[1]},
                                                                          "result_sha256": result}}}}
    stages = {"SG1": [_stage("SG1", pol, sg1)],
              "SG2": [_stage("SG2", pol, {"image": BUILD["image"], "dockerfile": {"sha256": BUILD["dockerfile_sha256"]}, "authorization": True},
                             sg2_status)],
              "SG3": [_stage("SG3", pol, {"identity": {"image_id": ID, "manifest_digest": MANIFEST_D, "config_digest": CONFIG_D},
                                          "platform": {"os": "linux", "architecture": "amd64"}, "diff_ids": LAYERS})]}
    ev = {"sbom": b'{"synthetic":"sbom"}', "conventional_scan": scan, "compiled_scan": scan, "provenance": b'{"synthetic":"provenance"}',
          "stages": stages}
    block = {st: {"status": "pass", "results_sha256": sorted(_sha(b) for b in stages[st])} for st in ("SG1", "SG2", "SG3")}
    block["SG0"] = {"status": "not_applicable", "justification": "no_gated_components"}  # the synthetic image has no gated component
    rec = A.candidate(kind="execution", purpose="synthetic evidence authorization", entry_points=["synthetic-entry"],
                      artifact={"image_id": ID, "index_digest": ID, "manifest_digest": MANIFEST_D, "config_digest": CONFIG_D,
                                "platform": plat, "components": {}, "build": dict(BUILD)},
                      evidence={"sbom_sha256": _sha(ev["sbom"]), "conventional_scan_sha256": _sha(scan), "compiled_scan_sha256": _sha(scan),
                                "provenance_sha256": _sha(ev["provenance"]),
                                "scanners": {"conventional": {"name": "grype", "version": "0.122.1"}, "compiled": {"name": "grype", "version": "0.122.1"}},
                                "db": {"schema_version": "v6.1.10", "built": db["status"]["built"], "source": "https://example.invalid/db"},
                                "stages": block},
                      policy={"version": pol_doc["version"], "sha256": pol["sha256"]}, verifier_sha256=V.bundle_sha256(),
                      principal=PRINCIPAL, issued_at=NOW - dt.timedelta(hours=1), expires_at=NOW + dt.timedelta(hours=11))
    return pol, ev, rec


def _trust_cfg(pol: dict, pubs: list[str], work: str, *, sequence=1, revoked_keys=(), ssh_sha=None, superseded=()) -> dict:
    return {"schema": T.SCHEMA, "identity": "trust-pdr-evidence", "version": "1.0.0", "sequence": sequence,
            "issued_at": C.fmt_utc(NOW - dt.timedelta(days=1)), "mode": "test", "enabled": True,
            "signers": [{"principal": PRINCIPAL, "public_key": k, "valid_after": C.fmt_utc(NOW - dt.timedelta(days=1)),
                         "valid_before": C.fmt_utc(NOW + dt.timedelta(days=1))} for k in pubs],
            "revoked": {"authorizations": [], "signer_keys": sorted(revoked_keys), "images": []},
            "policy_pin": {"sha256": pol["sha256"], "valid_until": C.fmt_utc(NOW + dt.timedelta(days=1))},
            "superseded_policies": sorted(superseded),
            "verifier_pin": {"sha256": V.bundle_sha256(), "version": IMPLEMENTATION_VERSION}, "superseded_verifiers": [],
            "interpreter": {"path": os.path.realpath(sys.executable), "sha256": _file_sha(os.path.realpath(sys.executable))},
            "ssh_keygen": {"path": T.SYSTEM_SSH_KEYGEN, "sha256": ssh_sha or _file_sha(T.SYSTEM_SSH_KEYGEN), "version": "10.2"},
            "work_root": work}


def _load(cfg: dict, state="match") -> T.Trust:
    data = SJ.canonical(cfg)
    st = R.state_for(cfg, _sha(data), C.fmt_utc(NOW)) if state == "match" else state
    return T.load_test(data, st)


def _codes(r: dict) -> dict:
    return {"status": r["status"], "codes": sorted({x["code"] for x in r["reasons"]})}


def crypto_local(pol_doc: dict) -> dict:
    pol, ev, rec = _fixture(pol_doc)
    with tempfile.TemporaryDirectory(prefix="pdr-evidence-keys-") as d:
        os.chmod(d, 0o700)
        work = Path(d) / "work"
        work.mkdir(mode=0o700)
        keys = {}
        for n in ("k", "k2"):
            subprocess.run([T.SYSTEM_SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-f", str(Path(d) / n)], check=True, env=_env(d),
                           capture_output=True, timeout=30)
            keys[n] = " ".join((Path(d) / f"{n}.pub").read_text().split()[:2])

        def sign(data: bytes, ns: str = A.NAMESPACE) -> bytes:
            return subprocess.run([T.SYSTEM_SSH_KEYGEN, "-Y", "sign", "-f", str(Path(d) / "k"), "-n", ns], input=data, env=_env(d),
                                  capture_output=True, check=True, timeout=30).stdout
        cfg = _trust_cfg(pol, [keys["k"]], str(work))
        trust = _load(cfg)
        sig = sign(rec)

        def v(**kw):
            a = dict(record=rec, signature=sig, evidence=ev, pol=pol, trust=trust)
            a.update(kw)
            try:
                return _codes(sg4_approval.verify("synthetic-entry", kind=a.pop("kind", "execution"), entry_point="synthetic-entry",
                                                  clock=C.FixedClock(NOW), **a))
            except T.TrustError as e:
                return {"status": "block", "codes": [e.code]}
        tampered = json.loads(rec)
        tampered["expires_at"] = C.fmt_utc(NOW + dt.timedelta(days=30))
        fpol, fev, frec = _fixture(pol_doc, sg2_status="block")

        def rollback_case():
            newer = _trust_cfg(pol, [keys["k"]], str(work), sequence=2, revoked_keys=[keys["k2"]])
            try:
                _load(cfg, state=R.state_for(newer, _sha(SJ.canonical(newer)), C.fmt_utc(NOW)))
            except T.TrustError as e:
                return {"status": "block", "codes": [e.code]}
            return {"status": "pass", "codes": []}

        def state_absent():
            try:
                _load(cfg, state=None)
            except T.TrustError as e:
                return {"status": "block", "codes": [e.code]}
            return {"status": "pass", "codes": []}
        cases = {
            "valid_signature_and_stage_records": v(),
            "tampered_record": v(record=A.canonical(tampered)),
            "wrong_namespace": v(signature=sign(rec, "git")),
            "rotated_key_old_signature": v(trust=_load(_trust_cfg(pol, [keys["k2"]], str(work), revoked_keys=[keys["k"]]))),
            "tampered_sbom": v(evidence=dict(ev, sbom=b"{}")),
            "stage_record_missing": v(evidence=dict(ev, stages={k: x for k, x in ev["stages"].items() if k != "SG3"})),
            "stage_failed_but_signed": v(record=frec, signature=sign(frec), evidence=fev),
            "ssh_keygen_pin_divergent": v(trust=_load(_trust_cfg(pol, [keys["k"]], str(work), ssh_sha="0" * 64))),
            "build_kind_for_execution": v(kind="build"),
            "no_trust_root": v(trust=None),
            "old_configuration_restored": rollback_case(),
            "rollback_state_absent": state_absent(),
        }
        work_left = sorted(p.name for p in work.iterdir())
    return {"evidence_class": "crypto-local", "keys": "disposable Ed25519 in an isolated temporary directory, deleted; not published",
            "principal": PRINCIPAL, "namespace": A.NAMESPACE, "signed_bytes_sha256": _sha(rec), "openssh": _openssh(),
            "ssh_keygen": "system file pinned by SHA-256, run from its checked descriptor (/proc/self/fd), PATH=/nonexistent",
            "cases": cases, "verifier_work_files_left": work_left, "keys_removed": not Path(d).exists()}


def _openssh() -> str:
    r = subprocess.run([T.SYSTEM_SSH_KEYGEN.replace("ssh-keygen", "ssh"), "-V"], capture_output=True, text=True, env={"PATH": "/nonexistent"})
    return (r.stderr or r.stdout).strip().split(",")[0]


def _oci_doc(**kw) -> dict:
    d = {"Id": ID, "Descriptor": {"mediaType": "application/vnd.oci.image.index.v1+json", "digest": ID},
         "Manifests": [{"ID": MANIFEST_D, "Kind": "image", "Available": True,
                        "Descriptor": {"mediaType": "application/vnd.oci.image.manifest.v1+json", "digest": MANIFEST_D,
                                       "platform": {"architecture": "amd64", "os": "linux"}}}],
         "RepoDigests": [], "Os": "linux", "Architecture": "amd64", "RootFS": {"Type": "layers", "Layers": LAYERS}}
    d.update(kw)
    return d


def simulated(pol_doc: dict) -> dict:
    plat = {"os": "linux", "architecture": "amd64", "variant": None}

    def res(doc, **kw):
        a = dict(image_id=ID, manifest_digest=MANIFEST_D, config_digest=CONFIG_D, platform=plat, layers=LAYERS, api_version="1.56")
        a.update(kw)
        try:
            out = O.resolve(doc, **a)
            return {"status": "pass", "store": out["store"]}
        except O.ResolveError as e:
            return {"status": "block", "codes": [e.code]}
    classic = _oci_doc(Id=CONFIG_D)
    classic.pop("Descriptor")
    oci = {"containerd_index_match": res(_oci_doc()),
           "manifest_divergent": res(_oci_doc(), manifest_digest="sha256:" + "9" * 64),
           "platform_absent": res(_oci_doc(), platform={"os": "linux", "architecture": "arm64", "variant": None}),
           "layers_divergent": res(_oci_doc(), layers=["sha256:" + "9" * 64]),
           "api_unsupported": res(_oci_doc(), api_version="1.47"),
           "classic_store_without_repo_digest": res(classic, image_id=CONFIG_D)}
    committed = P.load_untrusted(ROOT / P.POLICY_PATH)
    guard_out = {}
    for name, fn in {"require_image_committed_policy": lambda: guard.require_image("synthetic/app:1", "synthetic-entry", pol=committed),
                     "require_image_implicit_tag": lambda: guard.require_image("synthetic/app", "synthetic-entry", pol=committed),
                     "require_tool_image_no_grant": lambda: guard.require_tool_image(committed["policy"]["tool_images"][0], "tool-execution",
                                                                                     pol=committed)}.items():
        try:
            fn()
            guard_out[name] = {"status": "pass", "codes": []}
        except GateBlocked as e:
            guard_out[name] = _codes(e.result)
    with tempfile.TemporaryDirectory(prefix="pdr-evidence-bundle-") as d:
        for n in V.BUNDLE_FILES:
            (Path(d) / n).parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(ROOT / n, Path(d) / n)
        req = json.dumps({"schema": V.REQUEST_SCHEMA, "reference": "synthetic/app:1", "entry_point": "synthetic-entry",
                          "policy_b64": base64.b64encode(b"{}").decode(), "source_root": "/nonexistent"}).encode()
        entry = str(Path(d) / "tools/security/gate/verifier_entry.py")
        runs = {}
        for name, flags, env in (("isolated", ["-I", "-S", "-E"], {"LANG": "C"}),
                                 ("not_isolated", [], {"LANG": "C", "PYTHONPATH": d})):
            r = subprocess.run([sys.executable, *flags, entry], input=req, capture_output=True, env=env, cwd="/", timeout=60)
            out = json.loads(r.stdout)
            runs[name] = {"exit": r.returncode, "status": out["status"], "codes": out["reasons"]}
    return {"evidence_class": "simulated", "note": "synthetic Engine API documents, mocks and a temporary verifier copy; no docker, no image",
            "oci_identity": oci, "guard_production": guard_out, "verifier_entry_from_temporary_copy": runs,
            "summary_example": A.summary(_fixture(pol_doc)[2]).splitlines()}


def build(stage: Path, san) -> None:
    pol = P.load_untrusted(ROOT / P.POLICY_PATH)
    p = pol["policy"]
    files = {
        "gate-identity.json": {"evidence_class": "static", "contract": CONTRACT, "implementation": IMPLEMENTATION_VERSION,
                               "authorization_contract": A.CONTRACT, "namespace": A.NAMESPACE, "trust_schema": T.SCHEMA,
                               "verifier": {"bundle_sha256": V.bundle_sha256(), "files": len(V.BUNDLE_FILES), "installed": False,
                                            "install_root": V.INSTALL_ROOT},
                               "policy": {"schema": p["schema"], "version": p["version"], "sha256": pol["sha256"], "approvals_enabled": p["approval"]["enabled"],
                                          "db_max_age_hours": {"at_approval": p["vulnerability_db"]["max_age_hours_at_approval"],
                                                               "at_execution": p["vulnerability_db"]["max_age_hours_at_execution"]},
                                          "build_authorizations": len(p["build_authorizations"]), "pull_authorizations": len(p["pull_authorizations"]),
                                          "tool_grants": len(p["tool_grants"]), "prebuilt_images": len(p["prebuilt_images"]),
                                          "stage_requirements": p["stage_requirements"]},
                               "production_locations": {"trust": {"path": str(T.PRODUCTION_PATH), "present": T.PRODUCTION_PATH.exists()},
                                                        "state": {"path": str(R.STATE_PATH), "present": R.STATE_PATH.exists()},
                                                        "verifier": {"path": V.INSTALL_ROOT, "present": Path(V.INSTALL_ROOT).exists()}}},
        "crypto-local.json": crypto_local(p),
        "simulated-sign2.json": simulated(p),
    }
    sources = ["tools/security/gate/evidence_sign.py", P.POLICY_PATH, "tools/security/gate/guard.py", *V.BUNDLE_FILES]
    files["provenance.json"] = {"schema": SCHEMA, "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
                                "classes": {"crypto-local": "disposable keys in an isolated temporary directory",
                                            "static": "identities and digests only", "simulated": "synthetic fixtures and mocks",
                                            "operational-validation": "none: no trust root, state or verifier installed",
                                            "real-approvals": "none", "functional": "none: nothing was executed"},
                                "sources": [{"path": s, "sha256": hashlib.sha256((ROOT / s).read_bytes()).hexdigest()} for s in sources]}
    for name, obj in files.items():
        san.persist(obj, stage / name)
    san.persist({"sanitization": san.report(), "note": "counts per kind only"}, stage / "SANITIZATION-REPORT.json")
    entries = [{"path": f.name, "bytes": f.stat().st_size, "sha256": hashlib.sha256(f.read_bytes()).hexdigest()} for f in sorted(stage.iterdir())]
    (stage / "MANIFEST.json").write_text(json.dumps({"schema": SCHEMA, "entries": entries}, indent=1, sort_keys=True) + "\n")


def publish(out: Path, staging_root: Path | None = None) -> dict:
    from tools.security import safe_publish as SP
    from tools.security.evidence_sanitizer import EvidenceSanitizer
    san = EvidenceSanitizer()
    return SP.publish(lambda stage: build(stage, san), out, san, staging_root=staging_root)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--staging", type=Path)
    a = ap.parse_args(argv)
    res = publish(a.out, a.staging)
    print(json.dumps({"files": res["files"], "bytes": res["bytes"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
