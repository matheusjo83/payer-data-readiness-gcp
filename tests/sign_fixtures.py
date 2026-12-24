"""Fixtures for the signed-authorization tests (A24A-SIGN.1, A24A-SIGN.2; docs 46 and 48). pdr: security-relevant

Cryptographic tests use **disposable** Ed25519 keys generated in an isolated temporary directory with
an environment that has no `SSH_AUTH_SOCK` and a temporary HOME: the owner's keys, `~/.ssh`, any agent
and the SSH configuration are never consulted. Keys are removed with the directory at the end of each
test (`Keys.cleanup`). Principals end in `.invalid`, so a test trust configuration is refused by the
production loader. Nothing is versioned: no private key, test or real, exists in the repository.

A24A-SIGN.2: test trust configurations use schema 1.1 and are accepted only with a matching rollback state
(`rollback.state_for`); the pinned `ssh-keygen` and interpreter are the real root-owned system files, checked by
hash (read-only); the verifier's working root is a private directory inside the key directory.
"""

from __future__ import annotations

import copy
import datetime as dt
import hashlib
import json
import os
import subprocess
import tempfile
from pathlib import Path

import gate_fixtures as F
import sys

from tools.security.gate import authorization as A
from tools.security.gate import clock as C
from tools.security.gate import rollback as R
from tools.security.gate import strictjson as SJ
from tools.security.gate import trust as T
from tools.security.gate import verifier as V

OWNER = "owner@pdr-test.invalid"
AGENT = "agent@pdr-test.invalid"
ID = "sha256:" + "a" * 64
MANIFEST = "sha256:" + "c" * 64
CONFIG = "sha256:" + "d" * 64
INDEX = ID


def env(home: str) -> dict:
    return {"PATH": "/usr/bin:/bin", "HOME": home, "LANG": "C", "LC_ALL": "C"}


class Keys:
    """Disposable keys in an isolated directory (mode 0700)."""

    def __init__(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="pdr-test-keys-")
        self.dir = Path(self.tmp.name)
        os.chmod(self.dir, 0o700)
        self.pub = {}
        self.work = self.dir / "work"
        self.work.mkdir(mode=0o700)

    def make(self, name: str) -> str:
        key = self.dir / name
        subprocess.run([T.SYSTEM_SSH_KEYGEN, "-q", "-t", "ed25519", "-N", "", "-C", f"pdr-test-{name}", "-f", str(key)], check=True,
                       env=env(str(self.dir)), capture_output=True, timeout=30)
        self.pub[name] = " ".join(key.with_suffix(".pub").read_text().split()[:2])
        return self.pub[name]

    def sign(self, name: str, data: bytes, namespace: str = A.NAMESPACE) -> bytes:
        r = subprocess.run([T.SYSTEM_SSH_KEYGEN, "-Y", "sign", "-f", str(self.dir / name), "-n", namespace], input=data,
                           env=env(str(self.dir)), capture_output=True, timeout=30)
        assert r.returncode == 0, r.stderr
        return r.stdout

    def cleanup(self):
        self.tmp.cleanup()


LAYERS = ["sha256:" + "7" * 64]
BUILD = {"image": "synthetic/app:1", "dockerfile_sha256": "b" * 64}
COMPILED_SBOM = "f" * 64


def scan_files(conventional=None, compiled=None) -> dict:
    """The scan files as the authorization signs them (bytes)."""
    return {"conventional_scan": json.dumps(conventional or F.scan()).encode(), "compiled_scan": json.dumps(compiled or F.scan()).encode()}


def result_hash(data: bytes) -> str:
    """Result hash of a scan file as SG1 records it (`contract.canonical` of the parsed JSON)."""
    from tools.security.gate.contract import canonical
    return hashlib.sha256(canonical(json.loads(data))).hexdigest()


def sg1_evidence(art: dict, files: dict, *, conventional_target=None) -> dict:
    """A passing SG1 result's evidence about `art` and the signed scan files (R1 subject)."""
    target = conventional_target or {"type": "image_config", "sha256": art["config_digest"].split(":", 1)[1]}
    return {"compiled_sbom_sha256": COMPILED_SBOM,
            "subject": {"artifacts_sha256": sorted(set(art["components"].values())),
                        "scans": {"compiled": {"target": {"type": "compiled_sbom", "sha256": COMPILED_SBOM},
                                               "result_sha256": result_hash(files["compiled_scan"])},
                                  "conventional": {"target": target, "result_sha256": result_hash(files["conventional_scan"])}},
                        "supplementary": sorted(hashlib.sha256(b).hexdigest() for b in files.get("supplementary", []))}}


def sg2_evidence(build: dict | None) -> dict:
    b = build or BUILD
    return {"image": b["image"], "dockerfile": {"sha256": b["dockerfile_sha256"]}, "authorization": True}


def stage_result(stage: str, pol: dict, *, status="pass", reasons=(), evidence=None, policy_sha=None) -> bytes:
    return SJ.canonical({"stage": stage, "status": status, "reasons": list(reasons), "evidence": evidence or {},
                         "policy": {"version": pol["policy"]["version"], "sha256": policy_sha or pol["sha256"]}})


def stage_results(pol: dict, art: dict | None = None, files: dict | None = None) -> dict:
    """Passing SG0-SG3 records about `art` and the signed scan files (one SG0 record per gated component)."""
    a = art or artifact()
    files = files or scan_files()
    sg3 = {"identity": {"image_id": a["image_id"], "manifest_digest": a["manifest_digest"], "config_digest": a["config_digest"]},
           "platform": {k: v for k, v in a["platform"].items() if v}, "diff_ids": LAYERS, "binaries": dict(a["components"]), "user": "10001",
           "runs": {"entrypoint": [], "cmd": ["/app"], "healthcheck": None, "env": [{"name": "PATH", "value": "/usr/bin"}], "shell": [], "workdir": "/",
                    "stop_signal": None, "stop_timeout": None}}
    return {"SG0": [stage_result("SG0", pol, evidence={"sha256": h}) for h in sorted(set(a["components"].values()))],
            "SG1": [stage_result("SG1", pol, evidence=sg1_evidence(a, files))],
            "SG2": [stage_result("SG2", pol, evidence=sg2_evidence(a.get("build")))],
            "SG3": [stage_result("SG3", pol, evidence=sg3)]}


def evidence(pol: dict, *, conventional=None, compiled=None, art=None, stages=None) -> dict:
    files = scan_files(conventional, compiled)
    return {"sbom": b'{"synthetic":"sbom"}', **files, "provenance": b'{"synthetic":"provenance"}',
            "stages": stages if stages is not None else stage_results(pol, art, files)}


def stage_block(stages: dict, overrides: dict | None = None) -> dict:
    h = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    out = {st: {"status": "pass", "results_sha256": sorted(h(b) for b in stages.get(st, []))} for st in A.STAGES}
    out.update(overrides or {})
    return out


def evidence_block(ev: dict, stages_override: dict | None = None) -> dict:
    scan = json.loads(ev["conventional_scan"])
    st = scan["descriptor"]["db"]["status"]
    h = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    return {"sbom_sha256": h(ev["sbom"]), "conventional_scan_sha256": h(ev["conventional_scan"]), "compiled_scan_sha256": h(ev["compiled_scan"]),
            "provenance_sha256": h(ev["provenance"]), "supplementary_sha256": [],
            "scanners": {"conventional": {"name": "grype", "version": "0.122.1"}, "compiled": {"name": "grype", "version": "0.122.1"}},
            "db": {"schema_version": st["schemaVersion"], "built": st["built"], "source": st["from"]},
            "stages": stage_block(ev["stages"], stages_override)}


def artifact(image_id=ID, manifest=MANIFEST, arch="amd64", build=BUILD) -> dict:
    return {"image_id": image_id, "index_digest": image_id, "manifest_digest": manifest, "config_digest": CONFIG,
            "platform": {"os": "linux", "architecture": arch, "variant": None}, "components": {"usr/bin/app": "e" * 64},
            "built": [], "inputs": {}, "build": dict(build) if build else None}


def enabled_policy(**changes) -> dict:
    """The committed policy with approvals enabled, as a trusted policy would look after SIGN.3 (tests only)."""
    p = F.policy()
    p["policy"]["approval"]["enabled"] = True
    p["policy"]["approval"]["contract"] = A.CONTRACT  # the committed policy still names 1.2 until its own PR (doc 59)
    p["policy"]["build_authorizations"] = [dict(BUILD, reviewed=[])]
    for k, v in changes.items():
        p["policy"][k] = v
    from tools.security.gate.contract import digest
    p["sha256"] = digest(p["policy"])
    return p


def _file_sha(path: str) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


SSH_KEYGEN_SHA = _file_sha(T.SYSTEM_SSH_KEYGEN)
INTERPRETER = os.path.realpath(sys.executable)
INTERPRETER_SHA = _file_sha(INTERPRETER)


def trust_dict(keys: Keys, pol: dict, *, signer="owner", principal=OWNER, revoked_keys=(), revoked_auth=(), revoked_images=(),
               verifier=None, valid_after=F.NOW - dt.timedelta(days=30), valid_before=F.NOW + dt.timedelta(days=30),
               pin_until=F.NOW + dt.timedelta(days=7), mode="test", sequence=1, superseded_policies=(), ssh_sha=None,
               interpreter=None) -> dict:
    return {"schema": T.SCHEMA, "identity": "trust-pdr-test", "version": "1.0.0", "sequence": sequence,
            "issued_at": C.fmt_utc(F.NOW - dt.timedelta(days=1)), "mode": mode, "enabled": True,
            "signers": [{"principal": principal, "public_key": keys.pub[signer], "valid_after": C.fmt_utc(valid_after),
                         "valid_before": C.fmt_utc(valid_before)}],
            "revoked": {"authorizations": sorted(revoked_auth), "signer_keys": sorted(revoked_keys), "images": sorted(revoked_images)},
            "policy_pin": {"sha256": pol["sha256"], "valid_until": C.fmt_utc(pin_until)},
            "superseded_policies": sorted(superseded_policies),
            "verifier_pin": {"sha256": verifier or V.bundle_sha256(), "version": "1.16.0"}, "superseded_verifiers": [],
            "interpreter": {"path": INTERPRETER, "sha256": interpreter or INTERPRETER_SHA},
            "ssh_keygen": {"path": T.SYSTEM_SSH_KEYGEN, "sha256": ssh_sha or SSH_KEYGEN_SHA, "version": "10.2"},
            "work_root": str(keys.work)}


def load(cfg: dict, *, state="match", **kw) -> T.Trust:
    """A Trust from a test configuration and a rollback state ("match": the state of this configuration)."""
    data = SJ.canonical(cfg)
    st = R.state_for(cfg, hashlib.sha256(data).hexdigest(), C.fmt_utc(F.NOW)) if state == "match" else state
    return T.load_test(data, st, **kw)


def trust_cfg(keys: Keys, pol: dict, **kw) -> T.Trust:
    return load(trust_dict(keys, pol, **kw))


def record(pol: dict, ev: dict, *, kind="execution", entry="t", issued=F.NOW - dt.timedelta(hours=1), hours=12, principal=OWNER,
           art=None, reusable=True, max_uses=None, verifier=None, stages_override=None) -> bytes:
    return A.candidate(kind=kind, purpose="synthetic test authorization", entry_points=[entry], artifact=art or artifact(),
                       evidence=evidence_block(ev, stages_override), policy={"version": pol["policy"]["version"], "sha256": pol["sha256"]},
                       verifier_sha256=verifier or V.bundle_sha256(), principal=principal, issued_at=issued,
                       expires_at=issued + dt.timedelta(hours=hours), reusable=reusable, max_uses=max_uses)


def grant(reference: str, action: str, *, purpose="image-scan", hours=12, start=F.NOW - dt.timedelta(hours=1), db=None, network=None,
          platform="linux/amd64") -> dict:
    return {"reference": reference, "action": action, "purpose": purpose, "platform": platform,
            "valid_from": C.fmt_utc(start), "valid_until": C.fmt_utc(start + dt.timedelta(hours=hours)),
            "network": action in ("pull", "db-update") if network is None else network, "db": db}


def resign(data: bytes, keys: Keys, mutate) -> tuple[bytes, bytes]:
    """Re-canonicalize a mutated record (bypassing `candidate`) and sign it with the owner key."""
    r = json.loads(data)
    mutate(r)
    out = A.canonical(r)
    return out, keys.sign("owner", out)


def clone(obj):
    return copy.deepcopy(obj)
