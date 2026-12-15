"""Trust configuration and SSH signature verification (A24A-SIGN.1; doc 46 §5-§6). pdr: security-relevant

The trust configuration (`pdr.security-gate-trust/1.0`) names the authorized signers (principal, public
key, validity window, revocation), revoked authorization IDs, the policy hashes accepted (with a
validity limit) and the trusted verifier hashes. It is **not** read from the working clone nor from
`origin/main`: a pull request, or an agent with write access to the repository, cannot add a signer,
pin a policy or approve a verifier by committing a file.

Production location: `PRODUCTION_PATH` (`/etc/pdr-security-gate/trust.json`), accepted only when the file
and its directory are regular, owned by root and not writable by group or others, so that the agent's
OS user cannot change them. The file does not exist (nothing is installed by this stage): production
trust is **disabled** and every signed-authorization check blocks with `trust_root_not_configured`.
Test configurations (`mode: "test"`, principals under `.invalid`) are refused by the production loader.

Signature verification uses OpenSSH `ssh-keygen -Y verify` (SSHSIG) with the project namespace, a
temporary `allowed_signers` built from the trust configuration only, an explicit verification time from
the gate's clock, and an environment without `SSH_AUTH_SOCK` and with a temporary HOME (no personal
keys, agent or configuration are consulted). The module never signs.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path

from tools.security.gate import authorization as A
from tools.security.gate.clock import parse_utc

SCHEMA = "pdr.security-gate-trust/1.0"
PRODUCTION_PATH = Path("/etc/pdr-security-gate/trust.json")
REPO = Path(__file__).resolve().parents[3]
_KEY = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/=]{40,1024}$")
_HEX = re.compile(r"^[0-9a-f]{64}$")
# Files whose bytes make the verifier identity (the code that decides).
VERIFIER_FILES = ("__init__.py", "authorization.py", "clock.py", "contract.py", "guard.py", "policy.py", "sg1_inspect.py", "sg3_image.py",
                  "sg4_approval.py", "sg5_preexec.py", "trust.py", "trusted.py")


class TrustError(RuntimeError):
    pass


def verifier_sha256(root: Path | None = None) -> str:
    d = Path(root) if root else Path(__file__).resolve().parent
    h = hashlib.sha256()
    for n in VERIFIER_FILES:
        h.update(n.encode() + b"\0" + hashlib.sha256((d / n).read_bytes()).hexdigest().encode() + b"\n")
    return h.hexdigest()


def validate(cfg: dict, *, mode: str) -> dict:
    if not isinstance(cfg, dict) or cfg.get("schema") != SCHEMA:
        raise TrustError("trust configuration schema")
    want = {"schema", "mode", "enabled", "signers", "revoked_authorizations", "policy_pins", "verifier_pins"}
    if set(cfg) != want:
        raise TrustError("trust configuration fields differ")
    if cfg["mode"] != mode:
        raise TrustError(f"trust configuration mode is {cfg['mode']!r}, {mode!r} required")
    if cfg["enabled"] is not True:
        raise TrustError("trust configuration disabled")
    seen = set()
    for s in cfg["signers"]:
        if set(s) != {"principal", "public_key", "valid_after", "valid_before", "revoked"}:
            raise TrustError("signer fields differ")
        if not A._PRINCIPAL.match(s["principal"]) or not _KEY.match(s["public_key"]) or not isinstance(s["revoked"], bool):
            raise TrustError("signer entry invalid")
        if parse_utc(s["valid_before"]) <= parse_utc(s["valid_after"]):
            raise TrustError("signer validity window")
        if mode == "production" and s["principal"].endswith(".invalid"):
            raise TrustError("test principal in a production configuration")
        if (s["principal"], s["public_key"]) in seen:
            raise TrustError("duplicate signer")
        seen.add((s["principal"], s["public_key"]))
    if not all(isinstance(x, str) and A._ID.match(x) for x in cfg["revoked_authorizations"]):
        raise TrustError("revoked_authorizations")
    for p in cfg["policy_pins"]:
        if set(p) != {"sha256", "valid_until"} or not _HEX.match(p["sha256"]):
            raise TrustError("policy pin")
        parse_utc(p["valid_until"])
    for v in cfg["verifier_pins"]:
        if set(v) != {"sha256"} or not _HEX.match(v["sha256"]):
            raise TrustError("verifier pin")
    return cfg


def _root_owned(p: Path, lstat=os.lstat) -> bool:
    st = lstat(p)
    return st.st_uid == 0 and not (st.st_mode & (stat.S_IWGRP | stat.S_IWOTH)) and not stat.S_ISLNK(st.st_mode)


def load_production(path: Path = PRODUCTION_PATH, lstat=os.lstat) -> dict | None:
    """None when absent (disabled). Refuses a file inside the clone, not root-owned, writable by others,
    a symlink, a test configuration or a disabled one."""
    path = Path(path)
    try:
        lstat(path)
    except FileNotFoundError:
        return None
    if str(path.resolve()).startswith(str(REPO) + os.sep):
        raise TrustError("trust configuration inside the working clone")
    for p in (path, path.parent):
        if not _root_owned(p, lstat):
            raise TrustError("trust configuration or its directory not root-owned or writable by group/others")
    if not stat.S_ISREG(lstat(path).st_mode):
        raise TrustError("trust configuration is not a regular file")
    return validate(json.loads(path.read_text()), mode="production")


def load_test(path: Path) -> dict:
    """Test configurations only (isolated temporary directories); never accepted in production."""
    return validate(json.loads(Path(path).read_text()), mode="test")


def _ssh_time(s: str) -> str:
    return parse_utc(s).strftime("%Y%m%d%H%M%SZ")


def allowed_signers(cfg: dict) -> str:
    lines = []
    for s in cfg["signers"]:
        if s["revoked"]:
            continue
        lines.append(f'{s["principal"]} namespaces="{A.NAMESPACE}",valid-after="{_ssh_time(s["valid_after"])}",'
                     f'valid-before="{_ssh_time(s["valid_before"])}" {s["public_key"]}')
    return "\n".join(lines) + "\n"


def ssh_keygen() -> str:
    exe = shutil.which("ssh-keygen", path="/usr/bin:/bin:/usr/local/bin")
    if not exe:
        raise TrustError("ssh-keygen not available")
    return exe


def verify_signature(data: bytes, signature: bytes, *, principal: str, cfg: dict, namespace: str, at: str,
                     runner=subprocess.run) -> bool:
    """SSHSIG verification against the trust configuration's signers only, at time `at` (UTC)."""
    if not signature.startswith(b"-----BEGIN SSH SIGNATURE-----") or len(signature) > 16384:
        return False
    with tempfile.TemporaryDirectory(prefix="pdr-sshsig-") as d:
        os.chmod(d, 0o700)
        asf, sig = Path(d) / "allowed_signers", Path(d) / "data.sig"
        asf.write_text(allowed_signers(cfg))
        sig.write_bytes(signature)
        env = {"PATH": "/usr/bin:/bin", "HOME": d, "LANG": "C", "LC_ALL": "C"}
        r = runner([ssh_keygen(), "-Y", "verify", "-f", str(asf), "-I", principal, "-n", namespace, "-s", str(sig),
                    f"-Overify-time={_ssh_time(at)}"], input=data, capture_output=True, env=env, timeout=30)
        return r.returncode == 0
