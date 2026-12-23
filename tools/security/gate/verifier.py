"""Protected verifier outside the clone (A24A-SIGN.2, item C; doc 48 §3). pdr: security-relevant

For real approvals the decision is made by a **copy of this code installed outside the clone**, never by the
clone itself, by `origin/main`, by a candidate, by agent-supplied configuration or by environment variables:

    /usr/local/lib/pdr-security-gate/<version>/tools/...   root-owned copy of BUNDLE_FILES (installed by the owner;
                                                           SIGN.3, doc 48 §9; not done)
    <pinned interpreter> -I -S -E <copy>/tools/security/gate/verifier_entry.py   JSON request on stdin, decision on stdout

`-I` (isolated: no script directory, no user site, environment ignored), `-S` (no `site`), `-E` (no `PYTHON*`).
The entry puts only the bundle root in `sys.path`. Before deciding, `self_check` refuses: an interpreter that is
not isolated; an interpreter other than the pinned one (path and SHA-256); a bundle whose hash differs from the
trust configuration's single verifier pin (a modified or candidate verifier); any loaded module or `sys.path`
entry outside the bundle and the interpreter's standard library (a shadowing module).

The decision (`decide`) reads, itself: the trust configuration and rollback state (`trust.load_production`), the
policy bytes from the request accepted only if they are the pinned policy (`policy.load_pinned`), the authorization
source named in the request (untrusted storage; `source.py`), the image identity from the Engine API
(`oci_identity.py`), then runs SG5 (`sg5_preexec.check`). The clone's side (`invoke`) checks that the installed
entry and the interpreter sit in a root-owned chain and match their pins, runs the interpreter from its checked
descriptor with an empty environment, and accepts only a strict `pass` response for the requested image.

Standard library only; no cloud SDK; no network other than the local Engine API socket. This module never installs
anything (doc 48 §9 is a human procedure). Limits: doc 48 §2 (an agent with root-equivalent rights defeats any
root-owned copy; the operational boundary is an owner decision pending before SIGN.3).
"""

from __future__ import annotations

import base64
import hashlib
import json
import os
import subprocess
import sys
import sysconfig
from pathlib import Path

INSTALL_ROOT = "/usr/local/lib/pdr-security-gate"
REQUEST_SCHEMA = "pdr.security-gate-verify-request/1.0"
RESPONSE_SCHEMA = "pdr.security-gate-verify-response/1.0"
MAX_REQUEST = 1 << 20
MAX_RESPONSE = 1 << 20
TIMEOUT = 120
BUNDLE_FILES = (
    "tools/__init__.py", "tools/security/__init__.py", "tools/security/scan_compare.py",
    *(f"tools/security/gate/{n}.py" for n in (
        "__init__", "authorization", "clock", "contract", "env_approval", "oci_identity", "policy", "producers", "protected_file", "rollback",
        "run_binding", "sg4_approval", "sg5_preexec", "sk_flags", "source", "strictjson", "trust", "trusted", "verifier", "verifier_entry")),
)
REPO = Path(__file__).resolve().parents[3]


def bundle_sha256(root: Path | str | None = None) -> str:
    """Identity of the verifier: SHA-256 over the sorted (path, file SHA-256) of BUNDLE_FILES."""
    r = Path(root) if root else REPO
    h = hashlib.sha256()
    for n in sorted(BUNDLE_FILES):
        h.update(n.encode() + b"\0" + hashlib.sha256((r / n).read_bytes()).hexdigest().encode() + b"\n")
    return h.hexdigest()


def _within(path: str, roots: list[str]) -> bool:
    p = os.path.realpath(path)
    return any(p == r or p.startswith(r.rstrip("/") + "/") for r in roots)


def isolation_reasons(root: Path | str) -> list[dict]:
    """Interpreter flags, `sys.path` and loaded modules (no trust needed)."""
    from tools.security.gate.contract import reason
    rs = []
    f = sys.flags
    if not (f.isolated and f.no_site and f.ignore_environment):
        rs.append(reason("interpreter_not_isolated", "-I -S -E required"))
    paths = sysconfig.get_paths()
    std = sorted({os.path.realpath(paths[k]) for k in ("stdlib", "platstdlib") if paths.get(k)})
    allowed = [os.path.realpath(str(root)), *std]
    std_zip = {os.path.join(os.path.dirname(d), f"python{sys.version_info[0]}{sys.version_info[1]}.zip") for d in std}
    for entry in sys.path:
        if entry and not _within(entry, allowed) and os.path.realpath(entry) not in std_zip:
            rs.append(reason("foreign_path", "sys.path entry outside the bundle and the standard library"))
            break
    for name, mod in sorted(sys.modules.items()):
        fn = getattr(mod, "__file__", None)
        if fn and not _within(fn, allowed):
            rs.append(reason("foreign_module", name))
    return rs


def self_check(root: Path | str, trust) -> list[dict]:
    from tools.security.gate import trust as T
    from tools.security.gate.contract import reason
    rs = isolation_reasons(root)
    spec = trust["interpreter"]
    if os.path.realpath(sys.executable) != spec["path"]:
        rs.append(reason("interpreter_divergent", "not the pinned interpreter path"))
    else:
        try:
            os.close(T.pinned_executable(spec, owner_uid=trust.exec_owner_uid, anchor=trust.exec_anchor))
        except T.TrustError as e:
            rs.append(reason("interpreter_divergent", e.code))
    if bundle_sha256(root) != trust["verifier_pin"]["sha256"]:
        rs.append(reason("verifier_divergent", "bundle differs from the pinned verifier"))
    return rs


def _request(data: bytes) -> dict:
    from tools.security.gate import strictjson as SJ
    req = SJ.loads(data, max_bytes=MAX_REQUEST)
    if not isinstance(req, dict) or set(req) != {"schema", "reference", "entry_point", "policy_b64", "source_root"} \
            or req["schema"] != REQUEST_SCHEMA or not all(isinstance(v, str) for v in req.values()):
        raise ValueError("request fields")
    return req


def decide(req: dict, *, root, trust, clock=None, api=None) -> dict:
    """The decision inside the protected verifier (after `self_check`)."""
    from tools.security.gate import oci_identity as O
    from tools.security.gate import policy as P
    from tools.security.gate import sg5_preexec as S5
    from tools.security.gate import source as SRC
    from tools.security.gate.contract import reason, result
    try:
        pol = P.load_pinned(base64.b64decode(req["policy_b64"], validate=True), trust["policy_pin"]["sha256"])
    except (P.PolicyError, ValueError) as e:
        return result("SG5", req["entry_point"], reasons=[reason("policy_not_pinned", str(e))])
    api = api or O.EngineAPI()

    def inspect(ref):
        try:
            return api.inspect_reference(ref)
        except O.ResolveError:
            return None
    return S5.check(req["entry_point"], reference=req["reference"], pol=pol, inspect=inspect,
                    source=lambda image_id: SRC.lookup(req["source_root"], image_id=image_id, kind="execution", entry_point=req["entry_point"]),
                    resolver=O.resolver(api), trust=trust, clock=clock, verifier_root=root)


def respond(res: dict, *, trust=None, root=None) -> dict:
    ok = res.get("status") == "pass" and not res.get("reasons")
    ev = res.get("evidence") or {}
    return {"schema": RESPONSE_SCHEMA, "status": "pass" if ok else "block",
            "reasons": sorted({r["code"] for r in res.get("reasons", [])}) or ([] if ok else ["internal_error"]),
            "approved": {k: ev[k] for k in ("image_id", "platform", "manifest_digest", "authorization_id", "effective_until")} if ok else None,
            "verifier_sha256": bundle_sha256(root) if root else None,
            "trust": {"identity": trust["identity"], "sequence": trust["sequence"]} if trust is not None else None}


def main(root: str) -> int:
    """Entry of the installed verifier (`verifier_entry.py`). Exit 0 pass, 3 block, 2 bad request."""
    from tools.security.gate import trust as T
    from tools.security.gate.contract import reason, result
    trust = None
    try:
        req = _request(sys.stdin.buffer.read(MAX_REQUEST + 1))
    except Exception:  # noqa: BLE001 - any malformed request
        print(json.dumps(respond(result("SG5", "?", reasons=[reason("request_malformed")]))))
        return 2
    try:
        rs = isolation_reasons(root)
        trust = T.load_production()
        if trust is None:
            rs.append(reason("trust_root_not_configured"))
        else:
            rs += self_check(root, trust)
        res = result("SG5", req["entry_point"], reasons=rs) if rs else decide(req, root=root, trust=trust)
    except T.TrustError as e:
        res = result("SG5", req["entry_point"], reasons=[reason(e.code, str(e))])
    except Exception as e:  # noqa: BLE001 - fail closed
        res = result("SG5", req["entry_point"], reasons=[reason("internal_error", type(e).__name__)])
    out = respond(res, trust=trust, root=root)
    print(json.dumps(out, sort_keys=True))
    return 0 if out["status"] == "pass" else 3


# ------------------------------------------------------------------------------------------- clone side
def entry_path(trust) -> str:
    return f"{INSTALL_ROOT}/{trust['verifier_pin']['version']}/tools/security/gate/verifier_entry.py"


def invoke(reference: str, entry_point: str, *, pol: dict, trust, source_root: str, runner=subprocess.run,
           owner_uid: int = 0, anchor: str = "/", entry: str | None = None) -> dict:
    """Ask the installed verifier. Returns its response; any doubt is a block response (never an exception)."""
    from tools.security.gate import protected_file as PF
    from tools.security.gate import strictjson as SJ
    from tools.security.gate import trust as T

    def block(code, detail=""):
        return {"schema": RESPONSE_SCHEMA, "status": "block", "reasons": [code], "approved": None, "detail": detail[:200]}
    entry = entry or entry_path(trust)
    try:
        dfd, efd, _ = PF.open_checked(entry, max_bytes=1 << 20, owner_uid=owner_uid, anchor=anchor, forbidden_roots=(str(REPO),))
        os.close(efd)
        os.close(dfd)
    except FileNotFoundError:
        return block("verifier_not_installed")
    except PF.ProtectedFileError as e:
        return block("verifier_unprotected", e.code)
    try:
        exe = T.pinned_executable(trust["interpreter"], owner_uid=trust.exec_owner_uid, anchor=trust.exec_anchor)
    except T.TrustError as e:
        return block("interpreter_divergent", e.code)
    raw = (pol.get("raw_bytes") or b"")
    req = {"schema": REQUEST_SCHEMA, "reference": reference, "entry_point": entry_point,
           "policy_b64": base64.b64encode(raw).decode("ascii"), "source_root": source_root}
    try:
        r = runner([f"/proc/self/fd/{exe}", "-I", "-S", "-E", entry], input=json.dumps(req).encode(), capture_output=True,
                   env={"LANG": "C", "LC_ALL": "C"}, timeout=TIMEOUT, pass_fds=(exe,), cwd="/")
    except (OSError, subprocess.SubprocessError) as e:
        return block("verifier_failed", type(e).__name__)
    finally:
        os.close(exe)
    try:
        out = SJ.loads(r.stdout or b"", max_bytes=MAX_RESPONSE)
    except SJ.StrictJSONError:
        return block("verifier_response_malformed")
    if not isinstance(out, dict) or out.get("schema") != RESPONSE_SCHEMA:
        return block("verifier_response_malformed")
    if out.get("status") == "pass":
        a = out.get("approved") or {}
        if r.returncode != 0 or out.get("reasons") or out.get("verifier_sha256") != trust["verifier_pin"]["sha256"]:
            return block("verifier_response_inconsistent")
        if not isinstance(a, dict) or not all(isinstance(a.get(k), str) and a[k] for k in ("image_id", "platform", "manifest_digest", "authorization_id")):
            return block("verifier_response_inconsistent")
    return out
