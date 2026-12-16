"""Human approval through a GitHub deployment environment, bound to the exact image (A24A-SIGN.3-GH B2; ADR 0019). pdr: security-relevant

Modality `github-environment` of the runner trust anchor (no hardware key; D6 replaced, ADR 0019). The `execute`
job of the candidate workflow runs only after a required reviewer approved its environment. That alone does not
bind the approval to an image, so the reviewer must write, as the approval comment, exactly:

    approve <image ID> run <run ID> attempt <run attempt>

The job reads the run's review history (`GET /repos/{owner}/{repo}/actions/runs/{run_id}/approvals`: entries with
`environments`, `state`, `user`, `comment`) and accepts only when:

- exactly one entry approves the execution environment with that exact comment for this run and attempt (an
  approval of an earlier attempt or another run carries another comment and never matches; the image ID is known
  only after the `build` job of this run);
- its user is an approver of the anchor on `main`, by login **and** numeric ID;
- no entry rejected that environment, and no entry for it comes from anyone outside the anchor's approvers.

Anything missing, malformed, ambiguous or unexpected refuses (fail closed). The listing is data only; nothing from
a comment reaches a command. This is **not** equivalent to a hardware-key signature: GitHub is the only trust root
and a compromised host holding the owner's browser session could approve (D5, ADR 0019).
"""

from __future__ import annotations

import json
import re
import urllib.request

ENVIRONMENT = "gcp-candidate"
PRINCIPAL = "environment-approval@github-environment"  # the record's signer field in this modality (no key signs)
BUILD_ENVIRONMENT = "gcp-candidate-build"
MAX_BYTES = 1 << 20
MAX_ENTRIES = 100
_LOGIN = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,37}[A-Za-z0-9])?$")
_ENV = re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$")
_ID = re.compile(r"^sha256:[0-9a-f]{64}$")


def validate_approvers(approvers) -> list[dict]:
    if not isinstance(approvers, list) or not 1 <= len(approvers) <= 6:
        raise ValueError("approvers: 1 to 6 entries")
    seen = set()
    for a in approvers:
        if not isinstance(a, dict) or set(a) != {"login", "id"}:
            raise ValueError("approver fields")
        if not isinstance(a["login"], str) or not _LOGIN.match(a["login"]):
            raise ValueError("approver login")
        if not isinstance(a["id"], int) or isinstance(a["id"], bool) or not 1 <= a["id"] < 2 ** 53:
            raise ValueError("approver id")
        if a["login"].lower() in seen:
            raise ValueError("duplicate approver")
        seen.add(a["login"].lower())
    return approvers


def required_comment(image_id: str, run_id: int, run_attempt: int) -> str:
    if not _ID.match(image_id or "") or not isinstance(run_id, int) or not isinstance(run_attempt, int):
        raise ValueError("image ID, run ID and attempt required")
    return f"approve {image_id} run {run_id} attempt {run_attempt}"


def check(approvals, *, image_id: str, context: dict, approvers: list[dict], environment: str) -> list[tuple[str, str]]:
    """Every reason to refuse; empty only when the run's approval binds this image, run and attempt."""
    try:
        want = required_comment(image_id, context["run_id"], context["run_attempt"])
        validate_approvers(approvers)
    except (KeyError, TypeError, ValueError) as e:
        return [("approval_context_invalid", str(e))]
    if not isinstance(environment, str) or not _ENV.match(environment):
        return [("approval_context_invalid", "environment")]
    if not isinstance(approvals, list) or len(approvals) > MAX_ENTRIES:
        return [("approval_listing_invalid", "not a bounded list")]
    allowed = {(a["login"].lower(), a["id"]) for a in approvers}
    matches, out = 0, []
    for e in approvals:
        try:
            envs = {x["name"] for x in e["environments"]}
            state, user, comment = e["state"], e["user"], e["comment"]
            who = (user["login"].lower(), user["id"])
        except (KeyError, TypeError, AttributeError):
            return [("approval_listing_invalid", "entry fields")]
        if environment not in envs:
            continue
        if not isinstance(comment, str) or state not in ("approved", "rejected", "pending"):
            return [("approval_listing_invalid", "entry values")]
        if who not in allowed:
            out.append(("approval_by_unknown_user", str(who[0])))
            continue
        if state == "rejected":
            out.append(("approval_rejected", ""))
        elif state == "approved" and comment.strip() == want:
            matches += 1
    if matches == 0:
        out.append(("approval_not_bound", "no approval with the exact comment for this image, run and attempt"))
    elif matches > 1:
        out.append(("approval_ambiguous", "more than one matching approval"))
    return out


def fetch(repository: str, run_id: int, token: str, *, opener=urllib.request.urlopen) -> list:
    """The review history of this run (the repository and run come from the run context, never from an input)."""
    if not isinstance(run_id, int) or isinstance(run_id, bool) or run_id < 1:
        raise ValueError("run id")
    req = urllib.request.Request(f"https://api.github.com/repos/{repository}/actions/runs/{run_id}/approvals",
                                 headers={"Authorization": f"Bearer {token}", "Accept": "application/vnd.github+json",
                                          "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "pdr-security-gate"})
    with opener(req, timeout=30) as r:
        data = r.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("approval listing too large")
    out = json.loads(data)
    if not isinstance(out, list):
        raise ValueError("approval listing is not a list")
    return out
