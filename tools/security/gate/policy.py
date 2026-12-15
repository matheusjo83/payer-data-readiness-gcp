"""Security gate policy: load from the trusted commit, validate, hash. pdr: security-relevant

The policy that judges an artifact is the one at the trusted commit (`trusted.py`), never the copy in
the working tree or in the pull request under evaluation. `load_untrusted` exists for tests and for the
restrict-only bootstrap (a policy absent from the trusted commit): an untrusted policy can only block;
`trusted` is False and every approval path refuses it.
"""

from __future__ import annotations

import json
from pathlib import Path

from tools.security.gate import trusted
from tools.security.gate.contract import digest

POLICY_PATH = "tools/security/gate/policy.json"
SCHEMA = "pdr.security-gate-policy/1.0"  # evolved additively (A24A-SIGN.1): absent new fields grant nothing (doc 46 §4)
TOOL_ACTIONS = ("pull", "tool-execution", "db-update")   # tool_authorizations (1.1.0 shape, read by the base judge)
GRANT_ACTIONS = ("pull", "tool-execution", "db-update", "artifact-read", "result-publication")  # tool_grants (1.2.0)
NETWORK_ACTIONS = ("pull", "db-update")
STAGE_CONDITIONS = ("no_gated_components", "prebuilt_image_pinned_in_policy", "build_precedes_image")
MAX_GRANT_HOURS = 24
_REQUIRED = ("version", "severity", "kev", "high", "unidentified_relevant_component", "required_scans", "vulnerability_db",
             "approval", "artifact_types", "blocked_artifacts", "blocked_images", "tool_images", "build_authorizations", "limits")


class PolicyError(RuntimeError):
    pass


def _defaults(p: dict) -> dict:
    """Fields added by A24A-SIGN.1 are optional so that the 1.0.0 judge on the base commit still reads this
    policy; when absent they grant nothing: no tool action, no pull, no revocation (none needed), and
    the execution DB window equals the approval window."""
    q = json.loads(json.dumps(p))
    q.setdefault("tool_authorizations", [])
    q.setdefault("pull_authorizations", [])
    q.setdefault("revocations", {"authorizations": [], "images": []})
    q.setdefault("tool_grants", [])
    q.setdefault("prebuilt_images", [])
    q.setdefault("stage_requirements", None)  # absent: no signed authorization can satisfy SG4 (B1)
    q["vulnerability_db"].setdefault("max_age_hours_at_execution", q["vulnerability_db"].get("max_age_hours_at_approval"))
    return q


def validate(p: dict) -> dict:
    if not isinstance(p, dict) or p.get("schema") != SCHEMA:
        raise PolicyError("policy schema")
    missing = [k for k in _REQUIRED if k not in p]
    if missing:
        raise PolicyError(f"policy fields missing: {missing}")
    p = _defaults(p)
    if p["severity"].get("exceptions_allowed") is not False:
        raise PolicyError("exceptions are not allowed by this gate")
    if "Critical" not in p["severity"].get("block", []):
        raise PolicyError("Critical must block")
    if p["kev"] != "block" or p["unidentified_relevant_component"] != "block":
        raise PolicyError("KEV and unidentified relevant components must block")
    if sorted(p["required_scans"]) != ["compiled", "conventional"]:
        raise PolicyError("both scans are required")
    age = p["vulnerability_db"].get("max_age_hours_at_approval")
    if not isinstance(age, (int, float)) or not 0 < age <= 24:
        raise PolicyError("database age window must be within (0, 24] hours")
    ex = p["vulnerability_db"].get("max_age_hours_at_execution")
    if not isinstance(ex, (int, float)) or isinstance(ex, bool) or not 0 < ex <= 24:
        raise PolicyError("database age window at execution must be within (0, 24] hours")
    if p["approval"].get("validity_hours", 0) <= 0 or p["approval"]["validity_hours"] > 24:
        raise PolicyError("approval validity must be within (0, 24] hours")
    if not all(isinstance(t, str) and "@sha256:" in t for t in p["tool_images"]):
        raise PolicyError("tool images must be digest-pinned references")
    for t in p["tool_authorizations"]:
        if not isinstance(t, dict) or set(t) != {"reference", "name", "role", "platform", "actions", "runs_analyzed_artifact"}:
            raise PolicyError("tool authorization entry")
        if t["reference"] not in p["tool_images"] or t["runs_analyzed_artifact"] is not False or not set(t["actions"]) <= set(TOOL_ACTIONS):
            raise PolicyError("tool authorization must name a pinned tool image, never run the analyzed artifact, and list known actions only")
    _validate_additions(p)
    rv = p["revocations"]
    if set(rv) != {"authorizations", "images"} or not all(isinstance(x, list) for x in rv.values()):
        raise PolicyError("revocations")
    return p


def _validate_additions(p: dict) -> None:
    """Fields added in 1.2.0 (A24A-SIGN.2): stage requirements (B1), prebuilt images, tool grants (G)."""
    import re
    from tools.security.gate.clock import parse_utc
    hexd, dig = re.compile(r"^[0-9a-f]{64}$"), re.compile(r"^sha256:[0-9a-f]{64}$")
    sr = p["stage_requirements"]
    if sr is not None:
        if not isinstance(sr, dict) or set(sr) != {"build", "execution", "test", "publication"}:
            raise PolicyError("stage_requirements must cover build, execution, test and publication")
        for kind, stages in sr.items():
            if not isinstance(stages, dict) or set(stages) != {"SG0", "SG1", "SG2", "SG3"}:
                raise PolicyError(f"stage_requirements.{kind}: SG0-SG3 required")
            for st, conds in stages.items():
                if not isinstance(conds, list) or not set(conds) <= set(STAGE_CONDITIONS) or conds != sorted(set(conds)):
                    raise PolicyError(f"stage_requirements.{kind}.{st}: known conditions only")
        if any(sr[k]["SG1"] or sr[k]["SG3"] for k in ("execution", "test", "publication")):
            raise PolicyError("SG1 and SG3 can never be waived for execution, test or publication")
    pre = p["prebuilt_images"]
    if not isinstance(pre, list) or not all(isinstance(x, dict) and set(x) == {"digest", "name", "reason"} and dig.match(str(x["digest"]))
                                             for x in pre):
        raise PolicyError("prebuilt_images")
    roles = {t["reference"]: t for t in p["tool_authorizations"]}
    for g in p["tool_grants"]:
        if not isinstance(g, dict) or set(g) != {"reference", "action", "purpose", "platform", "valid_from", "valid_until", "network", "db"}:
            raise PolicyError("tool grant entry")
        if g["reference"] not in roles or g["action"] not in GRANT_ACTIONS or not isinstance(g["network"], bool):
            raise PolicyError("tool grant must name a pinned, authorized tool and a known action")
        if g["platform"] != roles[g["reference"]]["platform"]:
            raise PolicyError("tool grant platform differs from the pinned tool")
        if g["network"] != (g["action"] in NETWORK_ACTIONS):
            raise PolicyError("network only for pull and db-update")
        start, end = parse_utc(g["valid_from"]), parse_utc(g["valid_until"])
        if not start < end or (end - start).total_seconds() > MAX_GRANT_HOURS * 3600:
            raise PolicyError("tool grant validity must be within (0, 24] hours")
        needs_db = g["action"] == "tool-execution" and roles[g["reference"]]["role"] == "vulnerability-scan"
        if needs_db != (g["db"] is not None) or (g["db"] is not None and (set(g["db"]) != {"sha256", "built"} or not hexd.match(str(g["db"]["sha256"])))):
            raise PolicyError("a vulnerability scan grant needs exactly the pinned DB snapshot; other grants none")
        if g["db"] is not None:
            parse_utc(g["db"]["built"])


def load_trusted(ref: str = trusted.DEFAULT_REF, repo: Path = trusted.REPO, runner=None) -> dict:
    kw = {"runner": runner} if runner else {}
    commit = trusted.resolve(ref, repo, **kw)
    data = trusted.read(POLICY_PATH, commit, repo, **kw)
    try:
        raw = json.loads(data)
    except ValueError as e:
        raise trusted.TrustError("trusted file is not valid JSON") from e
    return {"policy": validate(raw), "trusted": True, "ref": ref, "commit": commit, "sha256": digest(raw), "raw_bytes": data}


def load_untrusted(path: Path | str) -> dict:
    data = Path(path).read_bytes()
    raw = json.loads(data)
    return {"policy": validate(raw), "trusted": False, "ref": None, "commit": None, "sha256": digest(raw), "raw_bytes": data}


def load_pinned(data: bytes, pin_sha256: str) -> dict:
    """The protected verifier's policy: bytes from any source, trusted only when their digest is the single
    policy pin of the trust configuration (not because they came from origin/main)."""
    from tools.security.gate import strictjson as SJ
    try:
        raw = SJ.loads(data, max_bytes=1 << 20)
    except SJ.StrictJSONError as e:
        raise PolicyError(f"policy bytes: {e}") from None
    pol = validate(raw)
    if digest(raw) != pin_sha256:
        raise PolicyError("policy is not the pinned one")
    return {"policy": pol, "trusted": True, "pinned": True, "ref": None, "commit": None, "sha256": digest(raw)}


def load_for_enforcement(ref: str = trusted.DEFAULT_REF, repo: Path = trusted.REPO, fallback: Path | None = None) -> dict:
    """Trusted policy if present at the trusted commit; otherwise the local copy as **restrict-only**
    (trusted=False: nothing can be approved, every block still applies). Any other error propagates."""
    try:
        return load_trusted(ref, repo)
    except trusted.TrustError:
        return load_untrusted(fallback or (Path(repo) / POLICY_PATH))


def blocked_artifact(p: dict, sha256: str) -> dict | None:
    return next((b for b in p["blocked_artifacts"] if b["sha256"] == sha256), None)


def blocked_image(p: dict, image_id: str) -> dict | None:
    return next((b for b in p["blocked_images"] if b["id"] == image_id), None)
