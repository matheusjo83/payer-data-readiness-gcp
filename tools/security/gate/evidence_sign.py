"""Publish the A24A-SIGN.1 evidence through safe_publish (doc 46 §13). pdr: security-relevant

    python3 tools/security/gate/evidence_sign.py --out docs/evidence/a24a-sign1 [--staging DIR]

Evidence classes, never mixed:
- `crypto-local`: SSHSIG sign/verify with **disposable** Ed25519 keys in an isolated temporary
  directory (no ~/.ssh, no SSH_AUTH_SOCK, temporary HOME), principal `*.invalid`, a **test** trust
  configuration; keys are deleted before publication and no key or signature is published (codes and
  hashes of the synthetic signed bytes only);
- `static`: gate, policy, contract and verifier identities; the production trust location (absent);
- `simulated`: SG4/SG5 results on synthetic fixtures and mocks (no docker, no image);
- `real-approvals`: none; `functional`: none.
Reuses evidence.py's metadata pattern and tools/security/safe_publish.py (sanitization, MANIFEST.json).
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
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
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import sg4_approval, sg5_preexec  # noqa: E402
from tools.security.gate import trust as T  # noqa: E402
from tools.security.gate.contract import digest  # noqa: E402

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


def _fixture(pol_doc: dict) -> tuple[dict, dict, bytes]:
    pol_doc = json.loads(json.dumps(pol_doc))
    pol_doc["approval"]["enabled"] = True  # synthetic copy only; the committed policy stays disabled
    pol = {"policy": pol_doc, "trusted": True, "ref": "synthetic", "commit": "0" * 40, "sha256": digest(pol_doc)}
    db = {"status": {"built": C.fmt_utc(NOW - dt.timedelta(hours=2)), "schemaVersion": "v6.1.10", "from": "https://example.invalid/db",
                     "valid": True}}
    scan = json.dumps({"descriptor": {"name": "grype", "version": "0.122.1", "db": db}, "matches": []}).encode()
    ev = {"sbom": b'{"synthetic":"sbom"}', "conventional_scan": scan, "compiled_scan": scan, "provenance": b'{"synthetic":"provenance"}',
          "sg1_result": json.dumps({"stage": "SG1", "status": "pass", "reasons": [], "policy": {"sha256": pol["sha256"]}}).encode()}
    rec = A.candidate(kind="execution", purpose="synthetic evidence authorization", entry_points=["synthetic-entry"],
                      artifact={"image_id": ID, "index_digest": ID, "manifest_digest": MANIFEST_D, "config_digest": CONFIG_D,
                                "platform": {"os": "linux", "architecture": "amd64", "variant": None}, "components": {}},
                      evidence={"sbom_sha256": _sha(ev["sbom"]), "conventional_scan_sha256": _sha(scan), "compiled_scan_sha256": _sha(scan),
                                "provenance_sha256": _sha(ev["provenance"]), "sg1_result_sha256": _sha(ev["sg1_result"]),
                                "scanners": {"conventional": {"name": "grype", "version": "0.122.1"}, "compiled": {"name": "grype", "version": "0.122.1"}},
                                "db": {"schema_version": "v6.1.10", "built": db["status"]["built"], "source": "https://example.invalid/db"}},
                      policy={"version": pol_doc["version"], "sha256": pol["sha256"]}, verifier_sha256=T.verifier_sha256(),
                      principal=PRINCIPAL, issued_at=NOW - dt.timedelta(hours=1), expires_at=NOW + dt.timedelta(hours=11))
    return pol, ev, rec


def crypto_local(pol_doc: dict) -> dict:
    pol, ev, rec = _fixture(pol_doc)
    with tempfile.TemporaryDirectory(prefix="pdr-evidence-keys-") as d:
        os.chmod(d, 0o700)
        key = Path(d) / "k"
        subprocess.run([T.ssh_keygen(), "-q", "-t", "ed25519", "-N", "", "-f", str(key)], check=True, env=_env(d), capture_output=True, timeout=30)

        def sign(data: bytes, ns: str = A.NAMESPACE) -> bytes:
            return subprocess.run([T.ssh_keygen(), "-Y", "sign", "-f", str(key), "-n", ns], input=data, env=_env(d), capture_output=True,
                                  check=True, timeout=30).stdout
        pub = " ".join(key.with_suffix(".pub").read_text().split()[:2])
        cfg = {"schema": T.SCHEMA, "mode": "test", "enabled": True,
               "signers": [{"principal": PRINCIPAL, "public_key": pub, "valid_after": C.fmt_utc(NOW - dt.timedelta(days=1)),
                            "valid_before": C.fmt_utc(NOW + dt.timedelta(days=1)), "revoked": False}],
               "revoked_authorizations": [], "policy_pins": [{"sha256": pol["sha256"], "valid_until": C.fmt_utc(NOW + dt.timedelta(days=1))}],
               "verifier_pins": [{"sha256": T.verifier_sha256()}]}
        T.validate(cfg, mode="test")
        sig = sign(rec)

        def v(**kw):
            a = dict(record=rec, signature=sig, evidence=ev, pol=pol, trust_cfg=cfg)
            a.update(kw)
            r = sg4_approval.verify("synthetic-entry", kind=a.pop("kind", "execution"), entry_point="synthetic-entry", clock=C.FixedClock(NOW), **a)
            return {"status": r["status"], "codes": sorted({x["code"] for x in r["reasons"]})}
        tampered = json.loads(rec)
        tampered["expires_at"] = C.fmt_utc(NOW + dt.timedelta(days=30))
        cases = {"valid_signature": v(), "tampered_record": v(record=A.canonical(tampered)), "wrong_namespace": v(signature=sign(rec, "git")),
                 "revoked_signer": v(trust_cfg=dict(cfg, signers=[dict(cfg["signers"][0], revoked=True)])),
                 "tampered_sbom": v(evidence=dict(ev, sbom=b"{}")), "build_kind_for_execution": v(kind="build"),
                 "no_trust_root": v(trust_cfg=None)}
    return {"evidence_class": "crypto-local", "keys": "disposable Ed25519 in an isolated temporary directory, deleted; not published",
            "principal": PRINCIPAL, "namespace": A.NAMESPACE, "signed_bytes_sha256": _sha(rec), "openssh": _openssh(), "cases": cases,
            "keys_removed": not Path(d).exists()}


def _openssh() -> str:
    r = subprocess.run(["ssh", "-V"], capture_output=True, text=True, env={"PATH": "/usr/bin:/bin"})
    return (r.stderr or r.stdout).strip().split(",")[0]


def simulated(pol_doc: dict) -> dict:
    pol, ev, rec = _fixture(pol_doc)
    out = {}
    committed = P.load_untrusted(ROOT / P.POLICY_PATH)
    for name, kw in {
        "committed_policy_no_trust_root": dict(pol=committed, source=None, resolver=None, trust_cfg=None),
        "enabled_copy_no_trust_root": dict(pol=pol, source=lambda i: (rec, b"-----BEGIN SSH SIGNATURE-----", ev), resolver=None, trust_cfg=None),
        "implicit_tag": dict(pol=committed, reference="synthetic/app"),
    }.items():
        kw.setdefault("reference", "synthetic/app:1")
        r = sg5_preexec.check(name, inspect=lambda ref: ID, clock=C.FixedClock(NOW), **kw)
        out[name] = {"status": r["status"], "codes": sorted({x["code"] for x in r["reasons"]})}
    return {"evidence_class": "simulated", "note": "mocked docker inspect and resolver; no image", "sg5": out,
            "summary_example": A.summary(rec).splitlines()}


def build(stage: Path, san) -> None:
    pol = P.load_untrusted(ROOT / P.POLICY_PATH)
    p = pol["policy"]
    files = {
        "gate-identity.json": {"evidence_class": "static", "contract": CONTRACT, "implementation": IMPLEMENTATION_VERSION,
                               "authorization_contract": A.CONTRACT, "namespace": A.NAMESPACE, "verifier_sha256": T.verifier_sha256(),
                               "policy": {"schema": p["schema"], "version": p["version"], "sha256": pol["sha256"], "approvals_enabled": p["approval"]["enabled"],
                                          "db_max_age_hours": {"at_approval": p["vulnerability_db"]["max_age_hours_at_approval"],
                                                               "at_execution": p["vulnerability_db"]["max_age_hours_at_execution"]},
                                          "build_authorizations": len(p["build_authorizations"]), "pull_authorizations": len(p["pull_authorizations"]),
                                          "tool_actions_granted": sum(len(t["actions"]) for t in p["tool_authorizations"])},
                               "production_trust": {"path": str(T.PRODUCTION_PATH), "present": T.PRODUCTION_PATH.exists()}},
        "crypto-local.json": crypto_local(p),
        "simulated-sign.json": simulated(p),
    }
    sources = ["tools/security/gate/evidence_sign.py", P.POLICY_PATH, *[f"tools/security/gate/{n}" for n in T.VERIFIER_FILES]]
    files["provenance.json"] = {"schema": SCHEMA, "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
                                "classes": {"crypto-local": "disposable keys in an isolated temporary directory",
                                            "static": "identities and digests only", "simulated": "synthetic fixtures and mocks",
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
