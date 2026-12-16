"""Run binding of an execution authorization on a GitHub-hosted runner (A24A-SIGN.3-GH; doc 56). pdr: security-relevant

The owner signs **one** message per run: a run envelope (`pdr.run-authorization/1.0`, canonical JSON, SSHSIG
namespace `RUN_NAMESPACE`). It binds the exact authorization record bytes (contract 1.2: artifact, build, evidence,
stage records, policy, verifier) to one run: repository (name and numeric ID), workflow path, run ID, run attempt,
commit, image ID, policy hash, a 128-bit nonce produced by that run, and a validity window. A signature therefore
cannot be replayed in another run, attempt, repository, workflow, commit, artifact or policy, nor after expiry; a
record signature (authorization namespace) is never accepted as an envelope signature and vice versa.

Transport: the signature arrives in an issue comment, an **untrusted** channel. Comments are data only: never
interpolated into a command, never evaluated; size-limited; only comments created after the envelope was issued,
by an account with write access to the repository, are considered; exactly one distinct armored SSHSIG block must
be present among them (none: keep waiting; more than one: refused as ambiguous). Authenticity comes only from
`trust.verify_signature` with the signers of the trusted configuration.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import secrets

from tools.security.gate import authorization as A
from tools.security.gate.clock import fmt_utc, parse_utc

CONTRACT = "pdr.run-authorization/1.0"
RUN_NAMESPACE = "pdr-security-gate-run@v1"
MAX_ENVELOPE = 4096
MAX_COMMENT = 8192
MAX_COMMENTS = 300
MAX_VALIDITY_HOURS = 4
WORKFLOW = ".github/workflows/candidate.yml"
_REPO = re.compile(r"^[A-Za-z0-9][A-Za-z0-9-]{0,38}/[A-Za-z0-9._-]{1,100}$")
_SHA1 = re.compile(r"^[0-9a-f]{40}$")
_NONCE = re.compile(r"^[0-9a-f]{32}$")
_BLOCK = re.compile(rb"-----BEGIN SSH SIGNATURE-----\r?\n[A-Za-z0-9+/=\r\n]{40,6000}?-----END SSH SIGNATURE-----")
WRITERS = ("OWNER", "COLLABORATOR", "MEMBER")
FIELDS = {"contract", "namespace", "authorization_sha256", "repository", "repository_id", "workflow", "run_id", "run_attempt",
          "commit", "image_id", "policy_sha256", "nonce", "issued_at", "expires_at"}


class BindingError(ValueError):
    def __init__(self, msg: str, code: str = "run_binding_invalid"):
        self.code = code
        super().__init__(msg)


def _int(v, where: str, hi: int = 2 ** 53) -> int:
    if not isinstance(v, int) or isinstance(v, bool) or not 1 <= v < hi:
        raise BindingError(f"{where}: positive integer expected")
    return v


def context_from_env(env: dict) -> dict:
    """The run context from the runner's GitHub variables (validated; anything malformed refuses)."""
    try:
        ctx = {"repository": env["GITHUB_REPOSITORY"], "repository_id": int(env["GITHUB_REPOSITORY_ID"]),
               "workflow_ref": env["GITHUB_WORKFLOW_REF"], "run_id": int(env["GITHUB_RUN_ID"]),
               "run_attempt": int(env["GITHUB_RUN_ATTEMPT"]), "commit": env["GITHUB_SHA"], "ref": env["GITHUB_REF"]}
    except (KeyError, ValueError) as e:
        raise BindingError(f"run context incomplete: {e}", "run_context_invalid") from None
    validate_context(ctx)
    return ctx


def validate_context(ctx: dict) -> dict:
    if not isinstance(ctx.get("repository"), str) or not _REPO.match(ctx["repository"]):
        raise BindingError("repository", "run_context_invalid")
    for k in ("repository_id", "run_id", "run_attempt"):
        _int(ctx.get(k), k)
    if not isinstance(ctx.get("commit"), str) or not _SHA1.match(ctx["commit"]):
        raise BindingError("commit", "run_context_invalid")
    if ctx.get("ref") != "refs/heads/main":
        raise BindingError("the run is not on refs/heads/main", "run_not_on_main")
    want = f"{ctx['repository']}/{WORKFLOW}@refs/heads/main"
    if ctx.get("workflow_ref") != want:
        raise BindingError("the running workflow is not the candidate workflow on main", "run_context_invalid")
    return ctx


def canonical(obj) -> bytes:
    return A.canonical(obj)


def envelope(ctx: dict, record: bytes, *, policy_sha256: str, now, hours: int, nonce: str | None = None) -> bytes:
    """Producer (the run): the canonical envelope to be signed by the owner, for exactly this run and record."""
    validate_context(ctx)
    r = A.parse(record)
    if not 1 <= hours <= MAX_VALIDITY_HOURS:
        raise BindingError("validity window")
    env = {"contract": CONTRACT, "namespace": RUN_NAMESPACE, "authorization_sha256": hashlib.sha256(record).hexdigest(),
           "repository": ctx["repository"], "repository_id": ctx["repository_id"], "workflow": WORKFLOW,
           "run_id": ctx["run_id"], "run_attempt": ctx["run_attempt"], "commit": ctx["commit"],
           "image_id": r["artifact"]["image_id"], "policy_sha256": policy_sha256, "nonce": nonce or secrets.token_hex(16),
           "issued_at": fmt_utc(now), "expires_at": fmt_utc(now + dt.timedelta(hours=hours))}
    data = canonical(env)
    parse(data)
    return data


def parse(data: bytes) -> dict:
    if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_ENVELOPE:
        raise BindingError("envelope size")
    try:
        obj = json.loads(bytes(data).decode("ascii"), object_pairs_hook=A._dupless, parse_float=A._no_float,
                         parse_constant=A._no_const)
    except (UnicodeDecodeError, ValueError, A.AuthorizationError) as e:
        raise BindingError(f"envelope is not strict ASCII JSON: {e}") from None
    if not isinstance(obj, dict) or canonical(obj) != bytes(data):
        raise BindingError("envelope is not in canonical form")
    if set(obj) != FIELDS:
        raise BindingError("envelope fields differ")
    if obj["contract"] != CONTRACT or obj["namespace"] != RUN_NAMESPACE or obj["workflow"] != WORKFLOW:
        raise BindingError("envelope contract, namespace or workflow")
    for k in ("authorization_sha256", "policy_sha256"):
        if not isinstance(obj[k], str) or not A._HEX.match(obj[k]):
            raise BindingError(k)
    if not isinstance(obj["nonce"], str) or not _NONCE.match(obj["nonce"]):
        raise BindingError("nonce")
    if not isinstance(obj["image_id"], str) or not A._DIGEST.match(obj["image_id"]):
        raise BindingError("image_id")
    validate_context({**{k: obj[k] for k in ("repository", "repository_id", "run_id", "run_attempt", "commit")},
                      "ref": "refs/heads/main", "workflow_ref": f"{obj['repository']}/{WORKFLOW}@refs/heads/main"})
    issued, expires = parse_utc(obj["issued_at"]), parse_utc(obj["expires_at"])
    if not issued < expires or (expires - issued).total_seconds() > MAX_VALIDITY_HOURS * 3600:
        raise BindingError("envelope validity window")
    return obj


def check(envelope_bytes: bytes, record: bytes, ctx: dict, *, policy_sha256: str, now, expected_nonce: str) -> list[tuple[str, str]]:
    """Every mismatch between a (signature-verified) envelope and this run; empty when bound."""
    try:
        e = parse(envelope_bytes)
        validate_context(ctx)
    except BindingError as x:
        return [(x.code, str(x))]
    out = []
    if e["authorization_sha256"] != hashlib.sha256(record).hexdigest():
        out.append(("run_binding_mismatch", "authorization record"))
    for k in ("repository", "repository_id", "run_id", "run_attempt", "commit"):
        if e[k] != ctx[k]:
            out.append(("run_binding_mismatch", k))
    try:
        if e["image_id"] != A.parse(record)["artifact"]["image_id"]:
            out.append(("run_binding_mismatch", "image_id"))
    except A.AuthorizationError:
        out.append(("run_binding_mismatch", "record"))
    if e["policy_sha256"] != policy_sha256:
        out.append(("run_binding_mismatch", "policy"))
    if e["nonce"] != expected_nonce:
        out.append(("run_binding_replayed", "nonce of another run"))
    if now < parse_utc(e["issued_at"]):
        out.append(("run_binding_not_yet_valid", e["issued_at"]))
    if now >= parse_utc(e["expires_at"]):
        out.append(("run_binding_expired", e["expires_at"]))
    return out


def signature_from_comments(comments: list, *, after: str) -> tuple[str, bytes | None]:
    """('found', block) for exactly one distinct armored block; ('waiting', None) for none; ('ambiguous', None) for
    more than one; ('invalid', None) for a malformed listing. Comments are data only."""
    if not isinstance(comments, list) or len(comments) > MAX_COMMENTS:
        return "invalid", None
    t0 = parse_utc(after)
    blocks = set()
    for c in comments:
        if not isinstance(c, dict):
            return "invalid", None
        body, assoc, created = c.get("body"), c.get("author_association"), c.get("created_at")
        if not isinstance(body, str) or not isinstance(created, str) or assoc not in WRITERS:
            continue
        try:
            if parse_utc(created) < t0:
                continue
        except ValueError:
            continue
        raw = body.encode("utf-8", "replace")
        if len(raw) > MAX_COMMENT:
            continue
        for m in _BLOCK.finditer(raw):
            blocks.add(m.group(0).replace(b"\r\n", b"\n") + b"\n")
    if not blocks:
        return "waiting", None
    if len(blocks) > 1:
        return "ambiguous", None
    return "found", blocks.pop()
