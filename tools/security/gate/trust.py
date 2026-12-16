"""Trust configuration and SSH signature verification (A24A-SIGN.1, A24A-SIGN.2; docs 46 and 48). pdr: security-relevant

The trust configuration (`pdr.security-gate-trust/1.1`) is the only source of: accepted signers, revocations
(authorizations, signer keys, images), the **single** active policy pin, the **single** authorized verifier,
the pinned interpreter and `ssh-keygen`, and the verifier's working directory. It is never read from the
working clone or from `origin/main`: a pull request, or an agent writing to the repository, cannot add a signer,
pin a policy or approve a verifier by committing a file.

Reading (B2, item D): `protected_file` (directory chain with `O_NOFOLLOW`, root-owned, not writable by group or
others, read from the checked descriptor, replacement detected), then `strictjson` (size limit 64 KiB, ASCII,
no duplicate key, no float), then an exact field set at every level (unknown, missing or ill-typed fields are
errors), sorted unique lists, no ambiguity (a revoked key cannot also be a signer, the active pins cannot be
superseded ones). Missing file: disabled (`None`). Anything else invalid: an error (fail closed).

Rollback (B3): the configuration carries `identity` and a monotonic `sequence`; it is accepted only together with
the protected state (`rollback.py`), which must record exactly this identity, sequence and configuration hash.

Version 1.0 (SIGN.1) had no sequence, identity or pinned executables; it is refused (`trust_schema_unsupported`).
It was never installed.

Signature verification (item F): `ssh-keygen -Y verify` from the **pinned** path, after checking the executable's
directory chain and SHA-256 on an open descriptor, executed through that descriptor (`/proc/self/fd/N`), so a
replacement between the check and the execution is not run. Environment allowlist only (no `PATH` lookup, no
`SSH_AUTH_SOCK`, no `LD_*`, temporary HOME). Working files live in a private directory created under the
configuration's `work_root` (never `TMPDIR`), created with `O_EXCL`, removed afterwards. Timeout 30 s, size limits.
The module never signs.
"""

from __future__ import annotations

import dataclasses
import hashlib
import os
import re
import shutil
import stat
import subprocess
import tempfile
from pathlib import Path, PurePosixPath

from tools.security.gate import authorization as A
from tools.security.gate import protected_file as PF
from tools.security.gate import sk_flags as SK
from tools.security.gate import strictjson as SJ
from tools.security.gate.clock import parse_utc

SCHEMA = "pdr.security-gate-trust/1.1"
OLD_SCHEMAS = ("pdr.security-gate-trust/1.0",)
PRODUCTION_PATH = Path("/etc/pdr-security-gate/trust.json")
MAX_BYTES = 64 * 1024
MAX_SIG = 16 * 1024
MAX_LIST = 1000
SSH_TIMEOUT = 30
MIN_SSH_VERSION = (8, 9)  # -Overify-time
SYSTEM_SSH_KEYGEN = "/usr/bin/ssh-keygen"  # test fixtures only (disposable keys); the verifier uses the pinned path
REPO = Path(__file__).resolve().parents[3]
_KEY = re.compile(r"^(ssh-ed25519|ecdsa-sha2-nistp256|ecdsa-sha2-nistp384|sk-ssh-ed25519@openssh\.com|sk-ecdsa-sha2-nistp256@openssh\.com) [A-Za-z0-9+/=]{40,1024}$")
_HEX = re.compile(r"^[0-9a-f]{64}$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_IDENT = re.compile(r"^trust-[a-z0-9][a-z0-9-]{0,62}$")
_SEMVER = re.compile(r"^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$")
_SSHVER = re.compile(r"^([1-9][0-9]?)\.([0-9]{1,2})$")
_FIELDS = {"schema", "identity", "version", "sequence", "issued_at", "mode", "enabled", "signers", "revoked", "policy_pin",
           "superseded_policies", "verifier_pin", "superseded_verifiers", "interpreter", "ssh_keygen", "work_root"}


class TrustError(RuntimeError):
    def __init__(self, msg: str, code: str = "trust_config_invalid"):
        self.code = code
        super().__init__(msg)


@dataclasses.dataclass(frozen=True)
class Trust:
    """A trust configuration accepted together with its rollback state. Only the loaders build one."""
    cfg: dict
    sha256: str
    mode: str
    rollback_checked: bool
    exec_owner_uid: int = 0     # owner of the pinned executables' directory chain (root in production)
    exec_anchor: str = "/"
    presence_check: object = None  # runner mode: test stand-in for sk_flags.attest; None uses sk_flags.attest
    modality: str = "sshsig"        # "sshsig" (owner key) or "github-environment" (ADR 0019); never both, no fallback
    approvers: tuple = ()           # github-environment: ({"login", "id"}, ...) from the anchor on main
    environment: str = "gcp-candidate"  # github-environment: the execution environment whose approval is required

    def __getitem__(self, k):
        return self.cfg[k]


# ---------------------------------------------------------------------------------------------- validation
def _keys(obj, want: set, where: str):
    if not isinstance(obj, dict):
        raise TrustError(f"{where}: object expected")
    if set(obj) != want:
        raise TrustError(f"{where}: fields differ (unknown {sorted(set(obj) - want)}, missing {sorted(want - set(obj))})")


def _str(v, rx, where):
    if not isinstance(v, str) or not rx.match(v):
        raise TrustError(f"{where}: invalid value")
    return v


def _sorted_unique(v, rx, where):
    if not isinstance(v, list) or len(v) > MAX_LIST:
        raise TrustError(f"{where}: list expected (at most {MAX_LIST})")
    for x in v:
        _str(x, rx, f"{where}[]")
    if v != sorted(set(v)):
        raise TrustError(f"{where}: must be sorted and unique")
    return v


def _abs_path(v, where, *, under=None):
    if not isinstance(v, str):
        raise TrustError(f"{where}: path expected")
    try:
        p = PF._norm(v)
    except PF.ProtectedFileError:
        raise TrustError(f"{where}: absolute normalized path required") from None
    if under and not any(str(p).startswith(u + "/") for u in under):
        raise TrustError(f"{where}: must be under {', '.join(under)}")
    return v


def ssh_version(v: str) -> tuple[int, int]:
    m = _SSHVER.match(v or "")
    if not m:
        raise TrustError("ssh_keygen.version: MAJOR.MINOR expected")
    return int(m.group(1)), int(m.group(2))


def validate(cfg: dict, *, mode: str) -> dict:
    if not isinstance(cfg, dict) or cfg.get("schema") in OLD_SCHEMAS:
        raise TrustError("trust configuration schema 1.0 has no rollback fields; not supported", "trust_schema_unsupported")
    if cfg.get("schema") != SCHEMA:
        raise TrustError("trust configuration schema", "trust_schema_unsupported")
    _keys(cfg, _FIELDS, "trust")
    if cfg["mode"] != mode:
        raise TrustError(f"trust configuration mode is {cfg['mode']!r}, {mode!r} required")
    if cfg["enabled"] is not True:
        raise TrustError("trust configuration disabled", "trust_config_disabled")
    _str(cfg["identity"], _IDENT, "identity")
    _str(cfg["version"], _SEMVER, "version")
    if not isinstance(cfg["sequence"], int) or isinstance(cfg["sequence"], bool) or not 1 <= cfg["sequence"] < 2 ** 53:
        raise TrustError("sequence: positive integer expected")
    parse_utc(cfg["issued_at"])
    rv = cfg["revoked"]
    _keys(rv, {"authorizations", "signer_keys", "images"}, "revoked")
    _sorted_unique(rv["authorizations"], A._ID, "revoked.authorizations")
    _sorted_unique(rv["signer_keys"], _KEY, "revoked.signer_keys")
    _sorted_unique(rv["images"], _DIGEST, "revoked.images")
    if not isinstance(cfg["signers"], list) or not (0 if mode == "runner" else 1) <= len(cfg["signers"]) <= 8:
        raise TrustError("signers: 1 to 8 entries (0 only for a runner anchor of the github-environment modality)")
    seen = set()
    for s in cfg["signers"]:
        _keys(s, {"principal", "public_key", "valid_after", "valid_before"}, "signer")
        _str(s["principal"], A._PRINCIPAL, "signer.principal")
        _str(s["public_key"], _KEY, "signer.public_key")
        if parse_utc(s["valid_before"]) <= parse_utc(s["valid_after"]):
            raise TrustError("signer validity window")
        if mode == "production" and s["principal"].endswith(".invalid"):
            raise TrustError("test principal in a production configuration")
        if s["public_key"] in rv["signer_keys"]:
            raise TrustError("a revoked key is also listed as a signer (ambiguous)")
        if s["public_key"] in seen:
            raise TrustError("duplicate signer key")
        seen.add(s["public_key"])
    _keys(cfg["policy_pin"], {"sha256", "valid_until"}, "policy_pin")
    _str(cfg["policy_pin"]["sha256"], _HEX, "policy_pin.sha256")
    parse_utc(cfg["policy_pin"]["valid_until"])
    _sorted_unique(cfg["superseded_policies"], _HEX, "superseded_policies")
    if cfg["policy_pin"]["sha256"] in cfg["superseded_policies"]:
        raise TrustError("the active policy pin is also superseded (ambiguous)")
    _keys(cfg["verifier_pin"], {"sha256", "version"}, "verifier_pin")
    _str(cfg["verifier_pin"]["sha256"], _HEX, "verifier_pin.sha256")
    _str(cfg["verifier_pin"]["version"], _SEMVER, "verifier_pin.version")
    _sorted_unique(cfg["superseded_verifiers"], _HEX, "superseded_verifiers")
    if cfg["verifier_pin"]["sha256"] in cfg["superseded_verifiers"]:
        raise TrustError("the active verifier pin is also superseded (ambiguous)")
    _keys(cfg["interpreter"], {"path", "sha256"}, "interpreter")
    _abs_path(cfg["interpreter"]["path"], "interpreter.path", under=None if mode == "test" else ("/usr/bin",))
    _str(cfg["interpreter"]["sha256"], _HEX, "interpreter.sha256")
    _keys(cfg["ssh_keygen"], {"path", "sha256", "version"}, "ssh_keygen")
    _abs_path(cfg["ssh_keygen"]["path"], "ssh_keygen.path", under=None if mode == "test" else ("/usr/bin", "/bin"))
    _str(cfg["ssh_keygen"]["sha256"], _HEX, "ssh_keygen.sha256")
    if ssh_version(cfg["ssh_keygen"]["version"]) < MIN_SSH_VERSION:
        raise TrustError("ssh-keygen older than 8.9 (no verify-time)")
    _abs_path(cfg["work_root"], "work_root")
    return cfg


def parse(data: bytes, *, mode: str) -> tuple[dict, str]:
    try:
        cfg = SJ.loads(data, max_bytes=MAX_BYTES)
    except SJ.StrictJSONError as e:
        raise TrustError(f"trust configuration: {e}") from None
    return validate(cfg, mode=mode), hashlib.sha256(bytes(data)).hexdigest()


# ---------------------------------------------------------------------------------------------- loaders
def load_production(path: Path = PRODUCTION_PATH, *, state_path=None, owner_uid: int = 0, anchor: str = "/") -> Trust | None:
    """None when the configuration is absent (approvals impossible). Otherwise the configuration is read through
    the checked chain (outside the clone), parsed strictly and accepted only with a matching protected state."""
    from tools.security.gate import rollback as R
    try:
        data = PF.read(str(path), max_bytes=MAX_BYTES, owner_uid=owner_uid, anchor=anchor, forbidden_roots=(str(REPO),))
    except FileNotFoundError:
        return None
    except PF.ProtectedFileError as e:
        raise TrustError(f"trust configuration location: {e}", "trust_config_unprotected") from None
    cfg, sha = parse(data, mode="production")
    R.check(cfg, sha, R.load_state(state_path or R.STATE_PATH, owner_uid=owner_uid, anchor=anchor))
    return Trust(cfg=cfg, sha256=sha, mode="production", rollback_checked=True)


def load_test(data: bytes, state: dict | None, *, exec_owner_uid: int = 0, exec_anchor: str = "/") -> Trust:
    """Test configurations only (`mode: "test"`, principals under `.invalid`); refused by `load_production`."""
    from tools.security.gate import rollback as R
    cfg, sha = parse(data, mode="test")
    R.check(cfg, sha, state)
    return Trust(cfg=cfg, sha256=sha, mode="test", rollback_checked=True, exec_owner_uid=exec_owner_uid, exec_anchor=exec_anchor)


# ---------------------------------------------------------------------------------------------- SSHSIG
def _ssh_time(s: str) -> str:
    return parse_utc(s).strftime("%Y%m%d%H%M%SZ")


def allowed_signers(cfg) -> str:
    cfg = cfg.cfg if isinstance(cfg, Trust) else cfg
    from tools.security.gate.run_binding import RUN_NAMESPACE
    lines = [f'{s["principal"]} namespaces="{A.NAMESPACE},{RUN_NAMESPACE}",valid-after="{_ssh_time(s["valid_after"])}",'
             f'valid-before="{_ssh_time(s["valid_before"])}" {s["public_key"]}'
             for s in cfg["signers"] if s["public_key"] not in cfg["revoked"]["signer_keys"]]
    return "\n".join(lines) + "\n"


def file_sha256_fd(fd: int) -> str:
    h, off = hashlib.sha256(), 0
    while True:
        b = os.pread(fd, 1 << 20, off)
        if not b:
            return h.hexdigest()
        h.update(b)
        off += len(b)


def pinned_executable(spec: dict, *, owner_uid: int = 0, anchor: str = "/") -> int:
    """An open descriptor of the pinned executable, after the chain, type, mode and hash checks."""
    try:
        dfd, fd, st = PF.open_checked(spec["path"], max_bytes=256 << 20, owner_uid=owner_uid, anchor=anchor,
                                      forbidden_roots=(str(REPO),))
    except FileNotFoundError:
        raise TrustError("pinned executable absent", "executable_absent") from None
    except PF.ProtectedFileError as e:
        raise TrustError(f"pinned executable location: {e}", "executable_unprotected") from None
    os.close(dfd)
    if not st.st_mode & stat.S_IXUSR or file_sha256_fd(fd) != spec["sha256"]:
        os.close(fd)
        raise TrustError("pinned executable differs from its hash", "executable_divergent")
    return fd


def private_workdir(work_root: str) -> str:
    """A fresh 0700 directory under the configured root (not TMPDIR); the root must be a real directory owned
    by this user or root and not writable by others."""
    try:
        st = os.lstat(work_root)
    except OSError:
        raise TrustError("work_root absent", "work_root_invalid") from None
    if not stat.S_ISDIR(st.st_mode) or st.st_uid not in (0, os.geteuid()) or st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        raise TrustError("work_root must be a directory owned by the verifier user or root, not writable by others", "work_root_invalid")
    d = tempfile.mkdtemp(prefix="pdr-sshsig-", dir=work_root)
    st = os.lstat(d)
    if not stat.S_ISDIR(st.st_mode) or st.st_uid != os.geteuid() or stat.S_IMODE(st.st_mode) != 0o700:
        shutil.rmtree(d, ignore_errors=True)
        raise TrustError("private working directory not private", "work_root_invalid")
    return d


def _write_new(dirpath: str, name: str, data: bytes) -> str:
    fd = os.open(os.path.join(dirpath, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600)
    try:
        os.write(fd, data)
    finally:
        os.close(fd)
    return os.path.join(dirpath, name)


def verify_signature(data: bytes, signature: bytes, *, principal: str, trust: Trust, namespace: str, at: str,
                     runner=subprocess.run, _after_check=None) -> bool:
    """SSHSIG verification against the trust configuration's signers only, at time `at` (UTC)."""
    if not isinstance(trust, Trust):
        raise TrustError("a loaded Trust is required", "trust_root_not_configured")
    # Runner mode (doc 56 §5, option B): no released ssh-keygen enforces FIDO user presence or verification for
    # `-Y verify`, so after a good signature the flags are read by `sk_flags` from **these exact bytes** (`sig`),
    # which ssh-keygen verified with the flags inside the signed data. UP and UV are both required.
    check = trust.presence_check if trust.presence_check is not None else SK.attest
    if trust.mode == "runner" and not callable(check):
        raise TrustError("no FIDO presence check", "user_presence_unverifiable")
    if not isinstance(signature, (bytes, bytearray)):
        return False
    signature = bytes(signature)
    if not signature.startswith(b"-----BEGIN SSH SIGNATURE-----") or len(signature) > MAX_SIG or len(data) > A.MAX_RECORD:
        return False
    if not os.path.isdir("/proc/self/fd"):
        raise TrustError("descriptor execution unavailable on this platform", "platform_unsupported")
    exe = pinned_executable(trust["ssh_keygen"], owner_uid=trust.exec_owner_uid, anchor=trust.exec_anchor)
    d = None
    try:
        d = private_workdir(trust["work_root"])
        asf = _write_new(d, "allowed_signers", allowed_signers(trust).encode("ascii"))
        sig = _write_new(d, "data.sig", signature)
        if _after_check:
            _after_check()  # tests: replace the executable on disk after the hash check
        env = {"PATH": "/nonexistent", "HOME": d, "LANG": "C", "LC_ALL": "C"}
        r = runner([f"/proc/self/fd/{exe}", "-Y", "verify", "-f", asf, "-I", principal, "-n", namespace, "-s", sig,
                    f"-Overify-time={_ssh_time(at)}"], input=data, capture_output=True, env=env, timeout=SSH_TIMEOUT,
                   pass_fds=(exe,), cwd=d)
        good = r.returncode == 0 and (r.stdout or b"").startswith(b"Good ")
        keys = [s["public_key"] for s in trust["signers"] if s["public_key"] not in trust["revoked"]["signer_keys"]]
        if good and trust.mode == "runner" and check(signature, namespace=namespace, public_keys=keys) is not True:
            raise TrustError("signature does not attest FIDO user presence and verification", "user_presence_not_attested")
        return good
    finally:
        os.close(exe)
        if d:
            shutil.rmtree(d, ignore_errors=True)
