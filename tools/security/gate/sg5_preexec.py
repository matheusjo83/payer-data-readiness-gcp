"""SG5: check immediately before execution (fail closed). pdr: security-relevant

`check(reference)` resolves a **local** image reference to its image ID with `docker image inspect`
(never a pull), then requires: the reference is explicit (no implicit `latest`), the image is not
blocked, the trusted policy and a verified SG4 approval exist for exactly that ID, and a second
inspection right before returning still gives the same ID. It returns the approved image ID; the caller
must start exactly that ID (`run_argv` adds `--pull=never`), never the tag, so a tag moved or an image
replaced after the check cannot be executed under the approval (image IDs are content addresses).

Races: between the check and `docker run` the tag may move (irrelevant: the run uses the ID), the image
may be removed (the run fails with `--pull=never`; there is no fallback to another image or tag), or the
daemon may be replaced by the host owner (out of scope). Any exception becomes a block.

Not covered: the host owner can always run `docker run <anything>` by hand; this gate controls the
project's entry points only (doc 45 §8).
"""

from __future__ import annotations

import re
import subprocess
from typing import Callable

from tools.security.gate import policy as P
from tools.security.gate import sg4_approval
from tools.security.gate.contract import fail_closed, reason, result

_ID = re.compile(r"^sha256:[0-9a-f]{64}$")


def docker_inspect_id(ref: str, runner=subprocess.run) -> str | None:
    if not ref or ref.startswith("-"):
        return None
    r = runner(["docker", "image", "inspect", "--format", "{{.Id}}", "--", ref], capture_output=True, text=True, timeout=60)
    out = (r.stdout or "").strip()
    return out if r.returncode == 0 and _ID.match(out) else None


def explicit(ref: str) -> bool:
    """An image ID, a digest reference or name:tag. A bare name (implicit :latest) is refused."""
    if _ID.match(ref) or "@sha256:" in ref:
        return True
    last = ref.rsplit("/", 1)[-1]
    return ":" in last and not ref.endswith(":latest")


@fail_closed("SG5")
def check(subject: str, *, reference: str, pol: dict, inspect: Callable[[str], str | None] = docker_inspect_id,
          verify: Callable[..., dict] = sg4_approval.verify, now=None) -> dict:
    p = pol["policy"]
    if not explicit(reference):
        return result("SG5", subject, reasons=[reason("implicit_tag", "a bare name resolves to :latest; refused")], policy=p)
    if any(b in reference for b in p["blocked_image_names"]):
        return result("SG5", subject, reasons=[reason("image_blocked_by_policy")], policy=p)
    first = inspect(reference)
    if not first:
        return result("SG5", subject, reasons=[reason("image_absent", "not present locally; no pull, no fallback")], policy=p)
    if _ID.match(reference) and first != reference:
        return result("SG5", subject, reasons=[reason("identity_mismatch")], policy=p)
    if P.blocked_image(p, first):
        return result("SG5", subject, reasons=[reason("blocked_image")], policy=p)
    v = verify(subject, image_id=first, pol=pol, now=now) if now else verify(subject, image_id=first, pol=pol)
    rs = list(v.get("reasons", [])) if v.get("status") != "pass" else []
    if v.get("status") != "pass" and not rs:
        rs.append(reason("approval_invalid"))
    second = inspect(first)
    if second != first:
        rs.append(reason("artifact_changed_or_removed", "image ID changed or vanished during the check"))
    return result("SG5", subject, reasons=rs, policy=p, evidence={"image_id": first, "approval": v.get("evidence", {})},
                  limits=["the caller must run exactly evidence.image_id with --pull=never; manual docker commands are out of scope"])


def run_argv(image_id: str, argv_before_image: list[str], argv_after_image: list[str]) -> list[str]:
    """`docker run` argv bound to the approved ID. Refuses anything but an image ID."""
    if not _ID.match(image_id):
        raise ValueError("an image ID is required")
    if argv_before_image[:2] != ["docker", "run"]:
        raise ValueError("docker run expected")
    head = [a for a in argv_before_image if not a.startswith("--pull")]
    return [*head[:2], "--pull=never", *head[2:], image_id, *argv_after_image]
