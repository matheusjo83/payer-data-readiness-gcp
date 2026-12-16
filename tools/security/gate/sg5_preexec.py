"""SG5: check immediately before execution (fail closed; A24A-SIGN.1 R1-R2, A24A-SIGN.2). pdr: security-relevant

`check(reference)` is the decision the **protected verifier** makes (`verifier.py`; in production the clone
never decides): it resolves a **local** image reference to its image ID (never a pull), then requires an
explicit reference (no implicit `latest`), an image neither blocked nor revoked, an authorization source that
yields exactly one record (`source.py`), a verified **signed execution authorization** for exactly that ID
(SG4: trust with rollback state, single policy pin, signature, signer, scope, evidence, the SG0-SG3 records,
verifier identity, time), and the OCI resolver (`oci_identity.py`) confirming that the daemon holds the
authorized manifest for the authorized platform and the authorized ordered layer list (R2: one consistent list
from every SG3 record or refusal; compared when the inspect view is of the authorized platform, otherwise bound by
the manifest digest). A second
inspection right before returning must give the same ID.

It returns an `ApprovedImage`: the image ID plus the authorized platform, manifest and authorization.
Callers must run exactly that ID with `--platform <authorized>` and `--pull=never` (`run_argv`,
`platform_args`): the daemon may not select another platform of a multi-platform index, and no tag is
resolved later. When the manifest the daemon would run cannot be confirmed (no resolver: today), the
execution is blocked (`manifest_unverifiable`).

Races: a tag moved after the check is irrelevant (the run uses the ID); an image replaced under the same
tag has another ID and no authorization; an image removed makes `--pull=never` fail, with no fallback.
Not covered: the host owner can run any `docker` command by hand; the daemon itself is trusted.
"""

from __future__ import annotations

import re
import subprocess
from typing import Callable

from tools.security.gate import clock as C
from tools.security.gate import policy as P
from tools.security.gate import sg4_approval
from tools.security.gate.contract import fail_closed, reason, result

_ID = re.compile(r"^sha256:[0-9a-f]{64}$")
_DIFF_ID = _ID


class ApprovedImage(str):
    """An image ID returned by SG5, carrying the authorized platform and manifest."""

    def __new__(cls, image_id: str, platform: str, manifest_digest: str, authorization_id: str):
        if not _ID.match(image_id) or not platform:
            raise ValueError("approved image needs an image ID and a platform")
        obj = super().__new__(cls, image_id)
        obj.platform, obj.manifest_digest, obj.authorization_id = platform, manifest_digest, authorization_id
        return obj


def platform_args(image) -> list[str]:
    """`--platform` for an approved image; anything else is refused (no daemon-selected platform)."""
    if not isinstance(image, ApprovedImage):
        raise ValueError("only an ApprovedImage returned by SG5 can be executed")
    return ["--platform", image.platform]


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


def platform_str(p: dict) -> str:
    return "/".join(x for x in (p["os"], p["architecture"], p.get("variant")) if x)


@fail_closed("SG5")
def check(subject: str, *, reference: str, pol: dict, inspect: Callable[[str], str | None] = docker_inspect_id,
          source: Callable[[str], tuple | None] | None = None, resolver: Callable[[str, dict, list | None], dict] | None = None,
          trust=None, clock=None, runner=None, verifier_root=None, run: dict | None = None,
          approval: dict | None = None) -> dict:
    """`source(image_id)` -> (record bytes, signature bytes, evidence dict), or raises `source.SourceError`;
    `resolver(image_id, artifact, layers)` -> identity dict (`oci_identity.resolve`), or raises `ResolveError`."""
    from tools.security.gate.oci_identity import ResolveError
    from tools.security.gate.source import SourceError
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
    if P.blocked_image(p, first) or first in set(p.get("revocations", {}).get("images", [])):
        return result("SG5", subject, reasons=[reason("blocked_image")], policy=p)
    rs: list[dict] = []
    if source is None:
        rs.append(reason("authorization_source_not_configured"))
    bundle = None
    if source is not None:
        try:
            bundle = source(first)
        except SourceError as e:
            rs.append(reason(e.code, str(e)))
    rec, sig, ev = bundle if bundle else (None, None, None)
    v = sg4_approval.verify(subject, kind="execution", entry_point=subject, record=rec, signature=sig, evidence=ev, pol=pol,
                            trust=trust, clock=clock, runner=runner, verifier_root=verifier_root, run=run,
                            approval=approval)
    rs += v.get("reasons", []) if v.get("status") != "pass" else []
    if v.get("status") != "pass" and not v.get("reasons"):
        rs.append(reason("approval_invalid"))
    out_ev: dict = {"image_id": first}
    if v.get("status") == "pass":
        art = v["evidence"]["artifact"]
        plat = platform_str(art["platform"])
        if art["image_id"] != first:
            rs.append(reason("approval_for_other_image"))
        if resolver is None:
            rs.append(reason("manifest_unverifiable", "no resolver confirms the manifest the daemon would run"))
        else:
            try:
                got = resolver(first, art, _layers(ev))
                if got.get("manifest_digest") != art["manifest_digest"] or got.get("platform") != plat:
                    rs.append(reason("manifest_mismatch"))
            except LayersUnverifiable as e:
                rs.append(reason("layers_unverifiable", str(e)))
            except ResolveError as e:
                rs.append(reason(e.code, str(e)))
        out_ev.update(platform=plat, manifest_digest=art["manifest_digest"], authorization_id=v["evidence"]["authorization_id"],
                      effective_until=v["evidence"]["effective_until"])
    second = inspect(first)
    if second != first:
        rs.append(reason("artifact_changed_or_removed", "image ID changed or vanished during the check"))
    return result("SG5", subject, reasons=rs, policy=p, evidence=out_ev,
                  limits=["the caller must run exactly the returned ID with --platform and --pull=never; manual docker commands are out of scope"])


class LayersUnverifiable(Exception):
    """The SG3 records bound by the authorization do not give one well-formed ordered layer list (R2)."""


def _layers(ev: dict | None) -> list:
    """Authorized layer digests (`diff_ids`, ordered) from the SG3 records bound by the authorization (verified by SG4).

    A24A-SIGN.R R2: every SG3 record must carry the same non-empty ordered list of `sha256:` digests; absent,
    malformed, incomplete, reordered or divergent lists refuse (fail closed). The list is then compared with the
    image the daemon would run (`oci_identity.resolve`); there is no path that skips the layer comparison."""
    import json
    recs = ((ev or {}).get("stages") or {}).get("SG3") or []
    if not isinstance(recs, list) or not recs:
        raise LayersUnverifiable("no SG3 record")
    lists = []
    for b in recs:
        try:
            layers = (json.loads(b).get("evidence") or {}).get("diff_ids")
        except (ValueError, TypeError, AttributeError) as e:
            raise LayersUnverifiable("unreadable SG3 record") from e
        if not (isinstance(layers, list) and layers and all(isinstance(x, str) and _DIFF_ID.match(x) for x in layers)):
            raise LayersUnverifiable("SG3 record without a well-formed layer list")
        lists.append(layers)
    if any(x != lists[0] for x in lists[1:]):
        raise LayersUnverifiable("SG3 records disagree on the ordered layer list")
    return lists[0]


def approved(res: dict) -> ApprovedImage:
    e = res["evidence"]
    return ApprovedImage(e["image_id"], e["platform"], e["manifest_digest"], e["authorization_id"])


def run_argv(image: ApprovedImage, argv_before_image: list[str], argv_after_image: list[str]) -> list[str]:
    """`docker run` argv bound to the approved ID and platform; refuses anything but an ApprovedImage."""
    plat = platform_args(image)
    if argv_before_image[:2] != ["docker", "run"]:
        raise ValueError("docker run expected")
    head = [a for a in argv_before_image if not a.startswith("--pull") and not a.startswith("--platform")]
    return [*head[:2], "--pull=never", *plat, *head[2:], str(image), *argv_after_image]
