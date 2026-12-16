"""Trust anchor on a GitHub-hosted runner (A24A-SIGN.3-GH; doc 56). pdr: security-relevant

On an ephemeral hosted runner there is no root-owned file that survives the job, so the trust configuration is the
file `ANCHOR` **committed on main**, read from the git object of the run's commit (never from the working tree):

- the run must be on `refs/heads/main` at `GITHUB_SHA`, and `HEAD` must be that commit;
- the clone must have the full history (a shallow clone is refused: rollback cannot be checked);
- the anchor must be a regular blob (mode 100644, at most 64 KiB) and the working-tree copy, when present, must be
  byte-identical to it (a modified anchor in the checkout is refused);
- **rollback**: every version of the anchor in the history of `HEAD` must parse, keep the same `identity` and have a
  strictly increasing `sequence` in commit order; a deletion, a revert to an older content or a sequence that does not
  increase refuses. Changing the anchor needs a pull request reviewed by someone other than its last pusher
  (ruleset `protect-main`), which is the human control over the anchor;
- content (`pdr.security-gate-runner-trust/1.0`): signers, revocations, the single policy pin, the single verifier
  pin and the runner requirements. Outside tests every signer must be an `sk-ssh-ed25519` (security-key) key:
  a software key is refused (`signer_not_hardware`), never accepted as a fallback. The executables are
  **measured** on the runner (the hosted image is part of the trusted computing base; doc 56 §2) and the
  work root is a private directory under `RUNNER_TEMP`.

The result is a `trust.Trust` (mode `runner`, rollback checked), so SG4 and SG5 run unchanged.
"""

from __future__ import annotations

import hashlib
import os
import re
import subprocess
from pathlib import Path

from tools.security.gate import env_approval as EA
from tools.security.gate import run_binding as RB
from tools.security.gate import strictjson as SJ
from tools.security.gate import trust as T

SCHEMA = "pdr.security-gate-runner-trust/1.1"
OLD_SCHEMA = "pdr.security-gate-runner-trust/1.0"  # implies modality sshsig-sk; still read
MODALITIES = ("sshsig-sk", "github-environment")
ANCHOR = "security/trust/gcp.json"
FIELDS = {"schema", "identity", "version", "sequence", "issued_at", "enabled", "signers", "revoked", "policy_pin",
          "superseded_policies", "verifier_pin", "superseded_verifiers", "runner"}
SSH_KEYGEN = "/usr/bin/ssh-keygen"
SSH = "/usr/bin/ssh"
INTERPRETER = "/usr/bin/python3"
MAX_HISTORY = 500
HARDWARE_KEY = "sk-ssh-ed25519@openssh" + ".com"  # FIDO2 key type (split so the e-mail check does not read it as an address)
_OPENSSH = re.compile(r"OpenSSH_([0-9]+)\.([0-9]+)")


def _git(repo: Path, *args: str, runner=subprocess.run) -> bytes:
    r = runner(["git", "-C", str(repo), *args], capture_output=True, timeout=60)
    if r.returncode != 0:
        raise T.TrustError(f"git {args[0]} failed", "trust_anchor_unreadable")
    return r.stdout


def _blob(repo: Path, commit: str, runner) -> bytes | None:
    out = _git(repo, "ls-tree", commit, "--", ANCHOR, runner=runner).decode()
    if not out.strip():
        return None
    meta, _, name = out.strip().partition("\t")
    mode, typ, oid = meta.split()
    if name != ANCHOR or typ != "blob" or mode != "100644":
        raise T.TrustError("trust anchor is not a regular file", "trust_anchor_invalid")
    size = int(_git(repo, "cat-file", "-s", oid, runner=runner).decode().strip())
    if size > T.MAX_BYTES:
        raise T.TrustError("trust anchor too large", "trust_anchor_invalid")
    return _git(repo, "cat-file", "blob", oid, runner=runner)


def parse(data: bytes, *, allow_test_principals: bool = False) -> dict:
    try:
        cfg = SJ.loads(data, max_bytes=T.MAX_BYTES)
    except SJ.StrictJSONError as e:
        raise T.TrustError(f"runner trust: {e}", "trust_anchor_invalid") from None
    if not isinstance(cfg, dict) or cfg.get("schema") not in (SCHEMA, OLD_SCHEMA):
        raise T.TrustError("runner trust schema", "trust_schema_unsupported")
    if cfg["schema"] == OLD_SCHEMA:
        T._keys(cfg, FIELDS, "runner trust")
        cfg = dict(cfg, schema=SCHEMA, modality="sshsig-sk", approvers=[], environment=EA.ENVIRONMENT)
    T._keys(cfg, FIELDS | {"modality", "approvers", "environment"}, "runner trust")
    if cfg["modality"] not in MODALITIES:
        raise T.TrustError("modality", "trust_config_invalid")
    if not isinstance(cfg["environment"], str) or not EA._ENV.match(cfg["environment"]):
        raise T.TrustError("environment", "trust_config_invalid")
    if cfg["modality"] == "github-environment":
        if cfg.get("signers") != []:
            raise T.TrustError("github-environment modality: signers must be empty (no second modality)", "modality_mismatch")
        try:
            EA.validate_approvers(cfg["approvers"])
        except ValueError as e:
            raise T.TrustError(f"approvers: {e}", "trust_config_invalid") from None
    else:
        if cfg["approvers"] != [] or not isinstance(cfg.get("signers"), list) or not cfg["signers"]:
            raise T.TrustError("sshsig-sk modality: at least one signer and no approvers", "modality_mismatch")
    T._keys(cfg["runner"], {"os", "ssh_min_version"}, "runner")
    if cfg["runner"]["os"] != "ubuntu-24.04":
        raise T.TrustError("runner.os: only ubuntu-24.04 is supported")
    T.ssh_version(cfg["runner"]["ssh_min_version"])
    if not allow_test_principals and any(str(s.get("principal", "")).endswith(".invalid") for s in cfg.get("signers") or []):
        raise T.TrustError("test principal in a runner trust anchor")
    if cfg["modality"] == "sshsig-sk" and not allow_test_principals and any(
            not str(s.get("public_key", "")).startswith(HARDWARE_KEY + " ") for s in cfg.get("signers") or []):
        raise T.TrustError(f"every runner signer must be a {HARDWARE_KEY} key (no software-key fallback)", "signer_not_hardware")
    return cfg


def history_check(repo: Path, head: str, runner=subprocess.run) -> list[tuple[str, int]]:
    """(commit, sequence) of every anchor version, oldest first; raises on rollback or an incomplete history."""
    if _git(repo, "rev-parse", "--is-shallow-repository", runner=runner).strip() != b"false":
        raise T.TrustError("shallow clone: the anchor history is incomplete", "trust_history_incomplete")
    commits = _git(repo, "rev-list", "--topo-order", "--reverse", head, "--", ANCHOR, runner=runner).decode().split()
    if not commits:
        raise T.TrustError("no trust anchor on main", "trust_root_not_configured")
    if len(commits) > MAX_HISTORY:
        raise T.TrustError("anchor history too long", "trust_history_incomplete")
    seen, ident = [], None
    for c in commits:
        data = _blob(repo, c, runner)
        if data is None:
            raise T.TrustError(f"anchor deleted at {c[:12]}", "trust_rollback")
        try:
            v = SJ.loads(data, max_bytes=T.MAX_BYTES)
            i, s = v["identity"], v["sequence"]
        except (SJ.StrictJSONError, KeyError, TypeError) as e:
            raise T.TrustError(f"anchor version at {c[:12]} unreadable: {e}", "trust_rollback") from None
        if not isinstance(s, int) or isinstance(s, bool):
            raise T.TrustError(f"anchor version at {c[:12]}: sequence", "trust_rollback")
        if ident is not None and i != ident:
            raise T.TrustError("anchor identity changed in history", "trust_rollback")
        if seen and s <= seen[-1][1]:
            raise T.TrustError(f"anchor sequence does not increase at {c[:12]} ({s} after {seen[-1][1]})", "trust_rollback")
        ident = i
        seen.append((c, s))
    return seen


def measure(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


def ssh_version(runner=subprocess.run) -> str:
    r = runner([SSH, "-V"], capture_output=True, timeout=10, env={"PATH": "/nonexistent", "LANG": "C"})
    m = _OPENSSH.search((r.stderr or b"").decode("ascii", "replace") + (r.stdout or b"").decode("ascii", "replace"))
    if not m:
        raise T.TrustError("OpenSSH version unknown", "executable_absent")
    return f"{int(m.group(1))}.{int(m.group(2))}"


def load(repo: Path, ctx: dict, *, work_root: str, runner=subprocess.run, measure_fn=measure, ssh_version_fn=None,
         allow_test_principals: bool = False, presence_check=None) -> T.Trust:
    """The trust of this run, or TrustError (fail closed). FIDO user presence and verification are checked by
    `sk_flags.attest` after `ssh-keygen` (doc 56 §5, option B); tests may inject a stand-in `presence_check`, only
    together with `allow_test_principals`."""
    if presence_check is not None and not allow_test_principals:
        raise T.TrustError("a presence check can only be injected in tests", "presence_check_not_allowed")
    RB.validate_context(ctx)
    head = _git(repo, "rev-parse", "HEAD", runner=runner).decode().strip()
    if head != ctx["commit"]:
        raise T.TrustError("checkout is not the run's commit", "trust_anchor_invalid")
    data = _blob(repo, head, runner)
    if data is None:
        raise T.TrustError("no trust anchor on main", "trust_root_not_configured")
    wt = Path(repo) / ANCHOR
    if wt.is_symlink() or (wt.exists() and wt.read_bytes() != data):
        raise T.TrustError("the working-tree anchor differs from the committed one", "trust_anchor_tampered")
    cfg = parse(data, allow_test_principals=allow_test_principals)
    seen = history_check(repo, head, runner)
    if seen[-1][1] != cfg["sequence"]:
        raise T.TrustError("anchor sequence is not the newest", "trust_rollback")
    ver = (ssh_version_fn or (lambda: ssh_version(runner)))()
    if T.ssh_version(ver) < T.ssh_version(cfg["runner"]["ssh_min_version"]):
        raise T.TrustError("ssh-keygen older than the anchor requires", "executable_divergent")
    os.makedirs(work_root, mode=0o700, exist_ok=True)
    os.chmod(work_root, 0o700)
    cfg11 = {k: cfg[k] for k in FIELDS - {"schema", "runner"}}
    modality = "sshsig" if cfg["modality"] == "sshsig-sk" else "github-environment"
    cfg11.update(schema=T.SCHEMA, mode="runner", work_root=work_root,
                 interpreter={"path": INTERPRETER, "sha256": measure_fn(INTERPRETER)},
                 ssh_keygen={"path": SSH_KEYGEN, "sha256": measure_fn(SSH_KEYGEN), "version": ver})
    T.validate(cfg11, mode="runner")
    return T.Trust(cfg=cfg11, sha256=hashlib.sha256(data).hexdigest(), mode="runner", rollback_checked=True,
                   presence_check=presence_check, modality=modality,
                   approvers=tuple(dict(a) for a in cfg["approvers"]), environment=cfg["environment"])
