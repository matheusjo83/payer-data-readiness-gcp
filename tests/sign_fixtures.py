"""Fixtures for the signed-authorization tests (A24A-SIGN.1; doc 46). pdr: security-relevant

Cryptographic tests use **disposable** Ed25519 keys generated in an isolated temporary directory with
an environment that has no `SSH_AUTH_SOCK` and a temporary HOME: the owner's keys, `~/.ssh`, any agent
and the SSH configuration are never consulted. Keys are removed with the directory at the end of each
test (`Keys.cleanup`). Principals end in `.invalid`, so a test trust configuration is refused by the
production loader. Nothing is versioned: no private key, test or real, exists in the repository.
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
from tools.security.gate import authorization as A
from tools.security.gate import clock as C
from tools.security.gate import trust as T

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

    def make(self, name: str) -> str:
        key = self.dir / name
        subprocess.run([T.ssh_keygen(), "-q", "-t", "ed25519", "-N", "", "-C", f"pdr-test-{name}", "-f", str(key)], check=True,
                       env=env(str(self.dir)), capture_output=True, timeout=30)
        self.pub[name] = " ".join(key.with_suffix(".pub").read_text().split()[:2])
        return self.pub[name]

    def sign(self, name: str, data: bytes, namespace: str = A.NAMESPACE) -> bytes:
        r = subprocess.run([T.ssh_keygen(), "-Y", "sign", "-f", str(self.dir / name), "-n", namespace], input=data,
                           env=env(str(self.dir)), capture_output=True, timeout=30)
        assert r.returncode == 0, r.stderr
        return r.stdout

    def cleanup(self):
        self.tmp.cleanup()


def evidence(pol: dict, *, conventional=None, compiled=None) -> dict:
    sg1 = {"stage": "SG1", "status": "pass", "reasons": [], "policy": {"sha256": pol["sha256"]}}
    return {"sbom": b'{"synthetic":"sbom"}', "conventional_scan": json.dumps(conventional or F.scan()).encode(),
            "compiled_scan": json.dumps(compiled or F.scan()).encode(), "provenance": b'{"synthetic":"provenance"}',
            "sg1_result": json.dumps(sg1).encode()}


def evidence_block(ev: dict) -> dict:
    scan = json.loads(ev["conventional_scan"])
    st = scan["descriptor"]["db"]["status"]
    h = lambda b: hashlib.sha256(b).hexdigest()  # noqa: E731
    return {"sbom_sha256": h(ev["sbom"]), "conventional_scan_sha256": h(ev["conventional_scan"]), "compiled_scan_sha256": h(ev["compiled_scan"]),
            "provenance_sha256": h(ev["provenance"]), "sg1_result_sha256": h(ev["sg1_result"]),
            "scanners": {"conventional": {"name": "grype", "version": "0.122.1"}, "compiled": {"name": "grype", "version": "0.122.1"}},
            "db": {"schema_version": st["schemaVersion"], "built": st["built"], "source": st["from"]}}


def artifact(image_id=ID, manifest=MANIFEST, arch="amd64") -> dict:
    return {"image_id": image_id, "index_digest": image_id, "manifest_digest": manifest, "config_digest": CONFIG,
            "platform": {"os": "linux", "architecture": arch, "variant": None}, "components": {"usr/bin/app": "e" * 64}}


def enabled_policy(**changes) -> dict:
    """The committed policy with approvals enabled, as a trusted policy would look after SIGN.3 (tests only)."""
    p = F.policy()
    p["policy"]["approval"]["enabled"] = True
    for k, v in changes.items():
        p["policy"][k] = v
    from tools.security.gate.contract import digest
    p["sha256"] = digest(p["policy"])
    return p


def trust_cfg(keys: Keys, pol: dict, *, signer="owner", principal=OWNER, revoked=False, revoked_auth=(), verifier=None,
              valid_after=F.NOW - dt.timedelta(days=30), valid_before=F.NOW + dt.timedelta(days=30),
              pin_until=F.NOW + dt.timedelta(days=7), mode="test") -> dict:
    return {"schema": T.SCHEMA, "mode": mode, "enabled": True,
            "signers": [{"principal": principal, "public_key": keys.pub[signer], "valid_after": C.fmt_utc(valid_after),
                         "valid_before": C.fmt_utc(valid_before), "revoked": revoked}],
            "revoked_authorizations": list(revoked_auth),
            "policy_pins": [{"sha256": pol["sha256"], "valid_until": C.fmt_utc(pin_until)}],
            "verifier_pins": [{"sha256": verifier or T.verifier_sha256()}]}


def record(pol: dict, ev: dict, *, kind="execution", entry="t", issued=F.NOW - dt.timedelta(hours=1), hours=12, principal=OWNER,
           art=None, reusable=True, max_uses=None, verifier=None) -> bytes:
    return A.candidate(kind=kind, purpose="synthetic test authorization", entry_points=[entry], artifact=art or artifact(),
                       evidence=evidence_block(ev), policy={"version": pol["policy"]["version"], "sha256": pol["sha256"]},
                       verifier_sha256=verifier or T.verifier_sha256(), principal=principal, issued_at=issued,
                       expires_at=issued + dt.timedelta(hours=hours), reusable=reusable, max_uses=max_uses)


def resign(data: bytes, keys: Keys, mutate) -> tuple[bytes, bytes]:
    """Re-canonicalize a mutated record (bypassing `candidate`) and sign it with the owner key."""
    r = json.loads(data)
    mutate(r)
    out = A.canonical(r)
    return out, keys.sign("owner", out)


def clone(obj):
    return copy.deepcopy(obj)
