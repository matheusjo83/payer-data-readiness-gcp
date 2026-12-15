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
TOOL_ACTIONS = ("pull", "tool-execution", "db-update")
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
    rv = p["revocations"]
    if set(rv) != {"authorizations", "images"} or not all(isinstance(x, list) for x in rv.values()):
        raise PolicyError("revocations")
    return p


def load_trusted(ref: str = trusted.DEFAULT_REF, repo: Path = trusted.REPO, runner=None) -> dict:
    kw = {"runner": runner} if runner else {}
    commit = trusted.resolve(ref, repo, **kw)
    raw = trusted.read_json(POLICY_PATH, commit, repo, **kw)
    return {"policy": validate(raw), "trusted": True, "ref": ref, "commit": commit, "sha256": digest(raw)}


def load_untrusted(path: Path | str) -> dict:
    raw = json.loads(Path(path).read_text())
    return {"policy": validate(raw), "trusted": False, "ref": None, "commit": None, "sha256": digest(raw)}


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
