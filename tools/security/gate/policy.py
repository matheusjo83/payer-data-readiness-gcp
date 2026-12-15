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
SCHEMA = "pdr.security-gate-policy/1.0"
_REQUIRED = ("version", "severity", "kev", "high", "unidentified_relevant_component", "required_scans", "vulnerability_db",
             "approval", "artifact_types", "blocked_artifacts", "blocked_images", "tool_images", "build_authorizations", "limits")


class PolicyError(RuntimeError):
    pass


def validate(p: dict) -> dict:
    if not isinstance(p, dict) or p.get("schema") != SCHEMA:
        raise PolicyError("policy schema")
    missing = [k for k in _REQUIRED if k not in p]
    if missing:
        raise PolicyError(f"policy fields missing: {missing}")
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
    if p["approval"].get("validity_hours", 0) <= 0:
        raise PolicyError("approval validity")
    return p


def load_trusted(ref: str = trusted.DEFAULT_REF, repo: Path = trusted.REPO, runner=None) -> dict:
    kw = {"runner": runner} if runner else {}
    commit = trusted.resolve(ref, repo, **kw)
    p = validate(trusted.read_json(POLICY_PATH, commit, repo, **kw))
    return {"policy": p, "trusted": True, "ref": ref, "commit": commit, "sha256": digest(p)}


def load_untrusted(path: Path | str) -> dict:
    p = validate(json.loads(Path(path).read_text()))
    return {"policy": p, "trusted": False, "ref": None, "commit": None, "sha256": digest(p)}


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
