"""Entry-point guard: the one place project scripts call before starting a container, building an
image or loading native code on the host. pdr: security-relevant

    from tools.security.gate import guard
    image = guard.require_image(ref, "purpose")           # SG5: ApprovedImage; run it with sg5_preexec.run_argv
    guard.require_tool_image(ref, "tool-execution")        # pinned tool image + action granted by the trusted policy
    guard.require_pull(ref)                                # pull of an analyzed (non-tool) image: trusted policy only
    guard.require_build(image, dockerfile_text)            # SG2
    guard.require_host_load(paths)                         # DuckDB extensions on the host
    guard.refuse("path-id")                                # a path that cannot be protected: blocked

Every function raises `GateBlocked` (a RuntimeError) on block; none has a switch, environment
variable or flag that turns it off. The policy is read from the trusted commit; when that commit does
not carry the gate yet (bootstrap), the working-tree policy is used **restrict-only**: it can block,
never approve. Signed authorizations are verified only against the trust configuration outside the
clone (`trust.load_production`, doc 46); none is configured, so every execution blocks. Shell scripts call `python3 -m tools.security.gate.guard refuse <path-id>`.
"""

from __future__ import annotations

import sys
from pathlib import Path

from tools.security.gate import policy as P
from tools.security.gate import sg2_build, sg5_preexec, sg0_acquire
from tools.security.gate import trust as T
from tools.security.gate.contract import GateBlocked, reason, require_pass, result


def _policy(pol: dict | None) -> dict:
    return pol if pol is not None else P.load_for_enforcement()


def require_image(reference: str, purpose: str, *, pol: dict | None = None, inspect=None, source=None, resolver=None,
                  trust_cfg=None, clock=None) -> sg5_preexec.ApprovedImage:
    """SG5. Production: trust from `trust.load_production()` (absent: blocks), no authorization source and
    no manifest resolver configured (blocks). The returned ApprovedImage carries ID and platform."""
    kw = {"inspect": inspect} if inspect is not None else {}
    cfg = trust_cfg if trust_cfg is not None else T.load_production()
    res = sg5_preexec.check(purpose, reference=reference, pol=_policy(pol), source=source, resolver=resolver, trust_cfg=cfg,
                            clock=clock, **kw)
    require_pass(res)
    return sg5_preexec.approved(res)


def require_tool_image(reference: str, action: str, *, pol: dict | None = None) -> str:
    """Tool images (Syft, Grype) read the artifact; they are not the artifact. Allowed only when the
    **trusted** policy lists the exact digest-pinned reference and grants `action` (pull,
    tool-execution, db-update). A restrict-only (untrusted) policy never authorizes a tool. Static
    inspection needs no tool authorization; executing the analyzed artifact is never a tool action."""
    po = _policy(pol)
    rs = []
    if action not in P.TOOL_ACTIONS:
        rs.append(reason("tool_action_unknown", action))
    if not po.get("trusted"):
        rs.append(reason("policy_not_trusted", "restrict-only policy: tool images are never authorized from it"))
    entry = next((t for t in po["policy"]["tool_authorizations"] if t["reference"] == reference), None)
    if reference not in po["policy"]["tool_images"] or entry is None:
        rs.append(reason("tool_image_not_pinned_in_policy"))
    elif action not in entry["actions"]:
        rs.append(reason("tool_action_not_authorized", f"{entry['name']}: {action}"))
    require_pass(result("SG5", f"tool:{action}", reasons=rs, policy=po["policy"],
                        evidence={"reference": reference, "platform": entry["platform"] if entry else None}))
    return reference


def require_pull(reference: str, *, pol: dict | None = None) -> str:
    """Pull of an analyzed image (not a tool): only an exact digest-pinned reference listed in the trusted
    policy's `pull_authorizations` (empty). A pull is not an execution authorization."""
    po = _policy(pol)
    rs = []
    if not po.get("trusted"):
        rs.append(reason("policy_not_trusted"))
    if "@sha256:" not in reference:
        rs.append(reason("pull_not_digest_pinned"))
    if reference not in {a.get("reference") for a in po["policy"].get("pull_authorizations", [])}:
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
