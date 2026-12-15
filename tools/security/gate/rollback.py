"""Rollback protection of the trust configuration (A24A-SIGN.2, B3; doc 48 §6). pdr: security-relevant

The configuration's own `sequence` cannot protect it: a restored old file carries its old sequence. The
minimum trusted state is a **separate** root-owned file (`STATE_PATH`, schema
`pdr.security-gate-trust-state/1.0`) that records the identity, sequence and SHA-256 of the one configuration
in force, the revocations accumulated so far and the superseded policy and verifier pins.

Verification (`check`, read-only, every gated decision):
- state absent, unreadable or malformed: block (`trust_state_absent`, `trust_state_invalid`);
- identity differs: `trust_state_inconsistent`;
- configuration sequence lower than the state's: `trust_rollback`; higher: `trust_state_behind` (an installation
  that did not finish); equal with another hash: `trust_state_inconsistent`;
- the configuration must still contain every revocation and supersession of the state, and must not pin a
  superseded policy or verifier (`trust_rollback`).

Advancing (`advance`, run only by the owner's installation procedure as the state owner; never by the gate):
the new configuration must have a higher sequence, keep every revocation, and move a replaced policy or
verifier pin into the superseded list. The state is written atomically (`O_EXCL` temporary file in the same
directory, `fsync`, `rename`, directory `fsync`) under an exclusive `flock`; an interrupted update leaves the
old state, which then blocks the new configuration (`trust_state_behind`) until the update is repeated.

Not covered: an administrator who restores both the configuration and the state together; no remote storage,
TPM or external service is used (out of scope).
"""

from __future__ import annotations

import fcntl
import hashlib
import os
import re
import secrets
from pathlib import Path

from tools.security.gate import protected_file as PF
from tools.security.gate import strictjson as SJ
from tools.security.gate.clock import parse_utc

SCHEMA = "pdr.security-gate-trust-state/1.0"
STATE_PATH = Path("/var/lib/pdr-security-gate/state.json")
MAX_BYTES = 256 * 1024
_HEX = re.compile(r"^[0-9a-f]{64}$")
_FIELDS = {"schema", "trust_identity", "sequence", "config_sha256", "policy_pin", "verifier_pin", "revoked", "superseded_policies",
           "superseded_verifiers", "updated_at"}


def _err(msg: str, code: str):
    from tools.security.gate.trust import TrustError
    return TrustError(msg, code)


def validate_state(st: dict) -> dict:
    if not isinstance(st, dict) or st.get("schema") != SCHEMA or set(st) != _FIELDS:
        raise _err("trust state fields", "trust_state_invalid")
    if not isinstance(st["sequence"], int) or isinstance(st["sequence"], bool) or st["sequence"] < 1:
        raise _err("trust state sequence", "trust_state_invalid")
    for k in ("config_sha256", "policy_pin", "verifier_pin"):
        if not isinstance(st[k], str) or not _HEX.match(st[k]):
            raise _err(f"trust state {k}", "trust_state_invalid")
    rv = st["revoked"]
    if not isinstance(rv, dict) or set(rv) != {"authorizations", "signer_keys", "images"}:
        raise _err("trust state revoked", "trust_state_invalid")
    for v in (*rv.values(), st["superseded_policies"], st["superseded_verifiers"]):
        if not isinstance(v, list) or not all(isinstance(x, str) for x in v) or v != sorted(set(v)):
            raise _err("trust state lists must be sorted and unique", "trust_state_invalid")
    parse_utc(st["updated_at"])
    return st


def parse_state(data: bytes) -> dict:
    try:
        return validate_state(SJ.loads(data, max_bytes=MAX_BYTES))
    except SJ.StrictJSONError as e:
        raise _err(f"trust state: {e}", "trust_state_invalid") from None


def load_state(path=STATE_PATH, *, owner_uid: int = 0, anchor: str = "/") -> dict | None:
    try:
        return parse_state(PF.read(str(path), max_bytes=MAX_BYTES, owner_uid=owner_uid, anchor=anchor))
    except FileNotFoundError:
        return None
    except PF.ProtectedFileError as e:
        raise _err(f"trust state location: {e}", "trust_state_invalid") from None


def _missing(old: list, new: list) -> list:
    return sorted(set(old) - set(new))


def check(cfg: dict, cfg_sha: str, state: dict | None) -> None:
    if state is None:
        raise _err("no protected trust state: rollback cannot be excluded", "trust_state_absent")
    validate_state(state)
    if state["trust_identity"] != cfg["identity"]:
        raise _err("trust state belongs to another configuration identity", "trust_state_inconsistent")
    if cfg["sequence"] < state["sequence"]:
        raise _err("trust configuration older than the protected state", "trust_rollback")
    if cfg["sequence"] > state["sequence"]:
        raise _err("trust configuration newer than the protected state (installation not finished)", "trust_state_behind")
    if cfg_sha != state["config_sha256"]:
        raise _err("trust configuration differs from the one recorded at this sequence", "trust_state_inconsistent")
    for k in ("authorizations", "signer_keys", "images"):
        if _missing(state["revoked"][k], cfg["revoked"][k]):
            raise _err(f"revocation removed ({k})", "trust_rollback")
    if _missing(state["superseded_policies"], cfg["superseded_policies"]) or _missing(state["superseded_verifiers"], cfg["superseded_verifiers"]):
        raise _err("supersession removed", "trust_rollback")
    if cfg["policy_pin"]["sha256"] != state["policy_pin"] or cfg["verifier_pin"]["sha256"] != state["verifier_pin"]:
        raise _err("active pins differ from the protected state", "trust_state_inconsistent")


def state_for(cfg: dict, cfg_sha: str, at: str) -> dict:
    return {"schema": SCHEMA, "trust_identity": cfg["identity"], "sequence": cfg["sequence"], "config_sha256": cfg_sha,
            "policy_pin": cfg["policy_pin"]["sha256"], "verifier_pin": cfg["verifier_pin"]["sha256"],
            "revoked": {k: list(v) for k, v in cfg["revoked"].items()}, "superseded_policies": list(cfg["superseded_policies"]),
            "superseded_verifiers": list(cfg["superseded_verifiers"]), "updated_at": at}


def check_transition(old: dict | None, cfg: dict, *, initialize: bool) -> None:
    """Rules for moving the state to a new configuration (installation procedure)."""
    if old is None:
        if not initialize:
            raise _err("no state: initialization must be explicit", "trust_state_absent")
        return
    if cfg["identity"] != old["trust_identity"]:
        raise _err("identity change needs a new state (explicit re-initialization)", "trust_state_inconsistent")
    if cfg["sequence"] <= old["sequence"]:
        raise _err("sequence must increase", "trust_rollback")
    for k in ("authorizations", "signer_keys", "images"):
        if _missing(old["revoked"][k], cfg["revoked"][k]):
            raise _err(f"revocation removed ({k})", "trust_rollback")
    if _missing(old["superseded_policies"], cfg["superseded_policies"]) or _missing(old["superseded_verifiers"], cfg["superseded_verifiers"]):
        raise _err("supersession removed", "trust_rollback")
    if cfg["policy_pin"]["sha256"] in old["superseded_policies"] or cfg["verifier_pin"]["sha256"] in old["superseded_verifiers"]:
        raise _err("a superseded pin cannot become active again", "trust_rollback")
    if cfg["policy_pin"]["sha256"] != old["policy_pin"] and old["policy_pin"] not in cfg["superseded_policies"]:
        raise _err("a replaced policy pin must be listed as superseded", "trust_rollback")
    if cfg["verifier_pin"]["sha256"] != old["verifier_pin"] and old["verifier_pin"] not in cfg["superseded_verifiers"]:
        raise _err("a replaced verifier pin must be listed as superseded", "trust_rollback")


def advance(state_dir: Path, cfg_bytes: bytes, *, at: str, mode: str = "production", initialize: bool = False,
            owner_uid: int = 0, anchor: str = "/", _before_rename=None) -> dict:
    """Installation step (owner, outside the agent's session): validate `cfg_bytes` against the current state and
    replace the state atomically. Returns the new state."""
    from tools.security.gate import trust as T
    cfg, sha = T.parse(cfg_bytes, mode=mode)
    dfd = PF.open_dir(str(state_dir), owner_uid=owner_uid, anchor=anchor)
    lock = os.open("state.lock", os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o600, dir_fd=dfd)
    tmp = None
    try:
        fcntl.flock(lock, fcntl.LOCK_EX)
        old = load_state(Path(state_dir) / "state.json", owner_uid=owner_uid, anchor=anchor)
        check_transition(old, cfg, initialize=initialize)
        new = state_for(cfg, sha, at)
        data = SJ.canonical(new) + b"\n"
        tmp = f"state.json.tmp-{secrets.token_hex(8)}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0), 0o644, dir_fd=dfd)
        try:
            os.write(fd, data)
            os.fsync(fd)
        finally:
            os.close(fd)
        if _before_rename:
            _before_rename()  # tests: interruption between the write and the rename
        os.rename(tmp, "state.json", src_dir_fd=dfd, dst_dir_fd=dfd)
        tmp = None
        os.fsync(dfd)
        return new
    finally:
        if tmp:
            try:
                os.unlink(tmp, dir_fd=dfd)
            except OSError:
                pass
        fcntl.flock(lock, fcntl.LOCK_UN)
        os.close(lock)
        os.close(dfd)


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
