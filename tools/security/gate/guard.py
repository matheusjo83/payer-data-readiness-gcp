"""Entry-point guard: the one place project scripts call before starting a container, building an
image or loading native code on the host. pdr: security-relevant

    from tools.security.gate import guard
    image = guard.require_image(ref, "purpose")           # SG5 by the protected verifier: ApprovedImage; run it with sg5_preexec.run_argv
    guard.require_tool_image(ref, "tool-execution")        # pinned tool image + one grant of the pinned policy
    guard.require_pull(ref)                                # pull of an analyzed (non-tool) image: trusted policy only
    guard.require_build(image, dockerfile_text)            # SG2
    guard.require_host_load(paths)                         # DuckDB extensions on the host
    guard.refuse("path-id")                                # a path that cannot be protected: blocked

Every function raises `GateBlocked` (a RuntimeError) on block; none has a switch, environment
variable or flag that turns it off. The policy is read from the trusted commit; when that commit does
not carry the gate yet (bootstrap), the working-tree policy is used **restrict-only**: it can block,
never approve. Signed authorizations are verified only against the trust configuration outside the
clone (`trust.load_production`, docs 46 and 48) and decided by the protected verifier outside the clone
(`verifier.invoke`); none is installed, so every execution blocks. Shell scripts call `python3 -m tools.security.gate.guard refuse <path-id>`.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

from tools.security.gate import policy as P
from tools.security.gate import sg2_build, sg5_preexec, sg0_acquire
from tools.security.gate import trust as T
from tools.security.gate.contract import GateBlocked, reason, require_pass, result


def _policy(pol: dict | None) -> dict:
    return pol if pol is not None else P.load_for_enforcement()


AUTHORIZATION_SOURCE = Path.home() / ".local" / "share" / "pdr-security-gate" / "authorizations"  # untrusted storage (doc 48 §4)


def _blocked(stage: str, subject: str, code: str, detail: str = "", pol: dict | None = None):
    raise GateBlocked(result(stage, subject, reasons=[reason(code, detail)], policy=(pol or {}).get("policy")))


def _trust(loader):
    try:
        return loader()
    except T.TrustError as e:
        return e


def require_image(reference: str, purpose: str, *, pol: dict | None = None, trust_loader=None, invoke=None,
                  source_root: Path | str | None = None) -> sg5_preexec.ApprovedImage:
    """SG5 in production: the decision is made by the **protected verifier** outside the clone (`verifier.invoke`),
    never in this process. Blocks before that when the reference is implicit or blocked by name, when the policy is
    not trusted, or when no trust configuration with its rollback state is installed (today: always)."""
    from tools.security.gate import verifier as V
    po = _policy(pol)
    p = po["policy"]
    if not sg5_preexec.explicit(reference):
        _blocked("SG5", purpose, "implicit_tag", "a bare name resolves to :latest; refused", po)
    if any(b in reference for b in p["blocked_image_names"]):
        _blocked("SG5", purpose, "image_blocked_by_policy", "", po)
    trust = _trust(trust_loader or T.load_production)
    if isinstance(trust, T.TrustError):
        _blocked("SG5", purpose, trust.code, str(trust), po)
    if trust is None:
        _blocked("SG5", purpose, "trust_root_not_configured", "", po)
    if not po.get("trusted"):
        _blocked("SG5", purpose, "policy_not_trusted", "", po)
    try:
        out = (invoke or V.invoke)(reference, purpose, pol=po, trust=trust, source_root=str(source_root or AUTHORIZATION_SOURCE))
    except Exception as e:  # noqa: BLE001 - a failing verifier is a block, never a pass
        _blocked("SG5", purpose, "verifier_failed", type(e).__name__, po)
    if not isinstance(out, dict) or out.get("status") != "pass" or not isinstance(out.get("approved"), dict):
        raise GateBlocked(result("SG5", purpose, reasons=[reason(c) for c in (out.get("reasons") or ["verifier_failed"])], policy=p))
    a = out["approved"]
    return sg5_preexec.ApprovedImage(a["image_id"], a["platform"], a["manifest_digest"], a["authorization_id"])


def require_tool_image(reference: str, action: str, *, purpose: str = "image-scan", pol: dict | None = None, trust_loader=None,
                       clock=None, db: dict | None = None) -> str:
    """Tool images (Syft, Grype) read the artifact; they are not the artifact (item G, doc 48 §7). Allowed only
    when: the policy is trusted **and** is the trust configuration's single pin (a candidate or merely merged
    policy never authorizes a tool); the exact digest-pinned reference is listed with its role; exactly one
    `tool_grants` entry names this reference, action and purpose, for the tool's platform, inside its validity
    window (at most 24 h); network only for `pull` and `db-update`; a vulnerability scan runs only with the pinned
    DB snapshot (`db`: sha256 and built) no older than the execution window. `pull`, `tool-execution`,
    `db-update`, `artifact-read` and `result-publication` are separate actions; none authorizes executing the
    analyzed artifact. Static inspection needs no tool authorization."""
    import datetime as dt

    from tools.security.gate import clock as C
    po = _policy(pol)
    p = po["policy"]
    rs = []
    if action not in P.GRANT_ACTIONS:
        rs.append(reason("tool_action_unknown", action))
    if not po.get("trusted"):
        rs.append(reason("policy_not_trusted", "restrict-only policy: tool images are never authorized from it"))
    trust = _trust(trust_loader or T.load_production)
    if isinstance(trust, T.TrustError):
        rs.append(reason(trust.code))
    elif trust is None:
        rs.append(reason("trust_root_not_configured"))
    elif trust["policy_pin"]["sha256"] != po["sha256"]:
        rs.append(reason("policy_not_pinned"))
    entry = next((t for t in p["tool_authorizations"] if t["reference"] == reference), None)
    if reference not in p["tool_images"] or entry is None:
        rs.append(reason("tool_image_not_pinned_in_policy"))
    grants = [g for g in p.get("tool_grants", []) if g["reference"] == reference and g["action"] == action and g["purpose"] == purpose]
    if entry is not None and not grants:
        rs.append(reason("tool_action_not_authorized", f"{entry['name']}: {action} for {purpose}"))
    elif len(grants) > 1:
        rs.append(reason("tool_grant_ambiguous"))
    elif grants and entry is not None:
        g = grants[0]
        now = C.read(clock or C.SystemClock())
        if not C.parse_utc(g["valid_from"]) <= now < C.parse_utc(g["valid_until"]):
            rs.append(reason("tool_grant_expired"))
        if g["platform"] != entry["platform"]:
            rs.append(reason("tool_platform_mismatch"))
        if g["db"] is not None:
            if not db or db.get("sha256") != g["db"]["sha256"] or db.get("built") != g["db"]["built"]:
                rs.append(reason("db_mismatch", "not the pinned DB snapshot"))
            elif now - C.parse_utc(g["db"]["built"]) > dt.timedelta(hours=p["vulnerability_db"]["max_age_hours_at_execution"]):
                rs.append(reason("db_outdated"))
    require_pass(result("SG5", f"tool:{action}", reasons=rs, policy=p,
                        evidence={"reference": reference, "purpose": purpose, "platform": entry["platform"] if entry else None,
                                  "does_not_authorize": ["artifact-execution"]}))
    return reference


PULL_PURPOSES = ("analyzed-image", "candidate-base")


def require_pull(reference: str, *, pol: dict | None = None, purpose: str = "analyzed-image") -> str:
    """Pull of an image that is not a tool: only an exact digest-pinned reference listed in the trusted policy's
    `pull_authorizations` **for this purpose** (`analyzed-image`: the images workflow; `candidate-base`: an external
    image of a candidate Dockerfile, pulled by `build_pipeline` before its build). A pull is not an execution
    authorization."""
    po = _policy(pol)
    rs = []
    if not po.get("trusted"):
        rs.append(reason("policy_not_trusted"))
    if "@sha256:" not in reference:
        rs.append(reason("pull_not_digest_pinned"))
    entries = po["policy"].get("pull_authorizations", [])
    # policy 1.4.0 (doc 64): each entry names its purpose, so a base authorized for a candidate build is not an
    # analyzed image the images workflow may pull, and the reverse
    if purpose not in PULL_PURPOSES:
        rs.append(reason("pull_purpose_unknown"))
    pin = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,200}(:[A-Za-z0-9._-]{1,128})?@sha256:[0-9a-f]{64}$")
    if not isinstance(entries, list) or not all(isinstance(a, dict) and set(a) == {"reference", "purpose", "reason"} and pin.match(str(a["reference"]))
                                                 and a["purpose"] in PULL_PURPOSES
                                                 and isinstance(a["reason"], str) and a["reason"].strip() for a in entries) \
            or len({a["reference"] for a in entries}) != len(entries):
        # phase 0 (doc 63): unique digest-pinned references, each with a reason; anything else authorizes nothing
        rs.append(reason("pull_authorizations_invalid"))
    elif (reference, purpose) not in {(a["reference"], a["purpose"]) for a in entries}:
        rs.append(reason("pull_not_authorized"))
    require_pass(result("SG5", "pull", reasons=rs, policy=po["policy"]))
    return reference


def require_build(image: str, dockerfile: str, *, pol: dict | None = None) -> dict:
    return require_pass(sg2_build.check(image, image=image, dockerfile=dockerfile, pol=_policy(pol)))


def require_host_load(paths: list[Path | str], *, pol: dict | None = None) -> None:
    """Host-side native code (DuckDB extensions): hash every file that would be loaded. A blocked hash
    blocks; any other file blocks too unless the trusted policy lists it as approved for host load
    (`host_load_approved`, absent today). Missing files block (DuckDB would fetch them: INSTALL)."""
    po = _policy(pol)
    p = po["policy"]
    approved = {a["sha256"] for a in p.get("host_load_approved", [])} if po.get("trusted") else set()
    rs = []
    for path in paths:
        path = Path(path)
        if not path.is_file():
            rs.append(reason("host_artifact_absent", path.name))
            continue
        h, _ = sg0_acquire.sha256_file(path, p["limits"]["max_file_bytes_hashed"])
        if P.blocked_artifact(p, h):
            rs.append(reason("blocked_artifact", path.name))
        elif h not in approved:
            rs.append(reason("host_load_not_approved", path.name))
    if not paths:
        rs.append(reason("host_artifact_absent", "nothing declared"))
    require_pass(result("SG5", "host-load", reasons=rs, policy=p))


def refuse(path_id: str, detail: str = "") -> None:
    raise GateBlocked(result("SG5", path_id, reasons=[reason("path_blocked", detail or "execution path blocked by the security gate (doc 45 §7)")]))


def duckdb_extension_files(names: list[str], ext_dir: Path | str | None = None, version: str = "v1.5.6",
                           platform: str = "linux_amd64") -> list[Path]:
    base = Path(ext_dir) if ext_dir else Path.home() / ".duckdb" / "extensions"
    return [base / version / platform / f"{n}.duckdb_extension" for n in names]


def main(argv=None) -> int:
    a = list(sys.argv[1:] if argv is None else argv)
    if len(a) >= 2 and a[0] == "refuse":
        try:
            refuse(a[1])
        except GateBlocked as e:
            print(str(e), file=sys.stderr)
            return 3
    print("usage: guard refuse <path-id>", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
