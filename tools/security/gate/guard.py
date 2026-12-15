"""Entry-point guard: the one place project scripts call before starting a container, building an
image or loading native code on the host. pdr: security-relevant

    from tools.security.gate import guard
    image_id = guard.require_image(ref, "purpose")        # SG5; run exactly image_id with --pull=never
    guard.require_tool_image(ref)                          # pinned scanner image listed in the trusted policy
    guard.require_build(image, dockerfile_text)            # SG2
    guard.require_host_load(paths)                         # DuckDB extensions on the host
    guard.refuse("path-id")                                # a path that cannot be protected: blocked

Every function raises `GateBlocked` (a RuntimeError) on block; none has a switch, environment
variable or flag that turns it off. The policy is read from the trusted commit; when that commit does
not carry the gate yet (bootstrap), the working-tree policy is used **restrict-only**: it can block,
never approve. Shell scripts call `python3 -m tools.security.gate.guard refuse <path-id>`.
"""

from __future__ import annotations

import sys
from pathlib import Path

from tools.security.gate import policy as P
from tools.security.gate import sg2_build, sg5_preexec, sg0_acquire
from tools.security.gate.contract import GateBlocked, reason, require_pass, result


def _policy(pol: dict | None) -> dict:
    return pol if pol is not None else P.load_for_enforcement()


def require_image(reference: str, purpose: str, *, pol: dict | None = None, inspect=None, verify=None) -> str:
    kw = {}
    if inspect is not None:
        kw["inspect"] = inspect
    if verify is not None:
        kw["verify"] = verify
    res = sg5_preexec.check(purpose, reference=reference, pol=_policy(pol), **kw)
    require_pass(res)
    return res["evidence"]["image_id"]


def require_tool_image(reference: str, *, pol: dict | None = None) -> str:
    """Scanner images (Syft, Grype): allowed only as the exact digest-pinned reference in the policy.
    They are tools that read the artifact, not the artifact; this is not an artifact approval."""
    p = _policy(pol)["policy"]
    if reference not in p["tool_images"]:
        raise GateBlocked(result("SG5", "tool", reasons=[reason("tool_image_not_pinned_in_policy")]))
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
