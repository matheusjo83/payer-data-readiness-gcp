"""Supplementary advisory query for components whose scanner identity is only inferred (contract 1.3, doc 59). pdr: security-relevant

A component of the compiled inventory with `cpe_status: "inferred"` (its CPE has no dictionary entry, so a CPE scan
proves little) is identified only when a supplementary record shows, for its exact source commit:

1. **Verifiable identity**: the component's `source` names `repo`, `tag`, the 40-hex `commit` and the build `input`
   it was compiled from; `build_pipeline` requires that input to be an SG0-verified acquisition downloaded from
   `<repo>/archive/...` whose archive records exactly `commit` (`archive_commit`: the `comment` of the pax global
   header GitHub writes into its source archives); otherwise the pipeline refuses (`supplementary_identity_unverified`);
2. **Demonstrated coverage**: the advisory database answers a **positive control** in the same repository (a commit
   known to be affected, with the advisory ids it must return); if any expected id is missing, coverage is not
   shown and the result is inconclusive;
3. **The query itself**: all advisories for `commit`, every page followed.

Fail closed: a network error, a malformed answer, a page limit, a missing control id, an advisory without a usable
severity, an identity differing from the inventory, a record older than the policy's DB window: SG1 keeps the
component partially identified (blocking) or blocks on the finding. Advisories found are judged like scanner
findings (Critical blocks; High needs a triage entry by advisory id). Source: OSV (`https://api.osv.dev/v1/query`), no credential.
Provider- and candidate-neutral: any source-built candidate declares `source` on such components.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
import urllib.request

SCHEMA = "pdr.supplementary-scan/1.0"
ENDPOINT = "https://api.osv.dev/v1/query"
MAX_PAGES = 10
MAX_BYTES = 4 << 20
_COMMIT = re.compile(r"^[0-9a-f]{40}$")
_REPO = re.compile(r"^https://github\.com/[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{2,80}$")
SEVERITY_ORDER = ("Critical", "High", "Medium", "Low")


class Inconclusive(RuntimeError):
    pass


def validate_source(src) -> dict:
    if not isinstance(src, dict) or set(src) != {"repo", "tag", "commit", "input", "control"}:
        raise Inconclusive("source: repo, tag, commit, input, control")
    if not isinstance(src["input"], str) or not src["input"]:
        raise Inconclusive("source input")
    if not _REPO.match(str(src["repo"])) or not _COMMIT.match(str(src["commit"])) or not isinstance(src["tag"], str):
        raise Inconclusive("source identity")
    c = src["control"]
    if not isinstance(c, dict) or set(c) != {"commit", "expect"} or not _COMMIT.match(str(c["commit"])) or \
            not isinstance(c["expect"], list) or not c["expect"] or not all(isinstance(x, str) and _ID.match(x) for x in c["expect"]):
        raise Inconclusive("control: commit and at least one expected advisory id")
    if c["commit"] == src["commit"]:
        raise Inconclusive("the control must be another commit")
    return src


def archive_commit(path) -> str | None:
    """The commit a GitHub source archive records (pax global header `comment`), read as data: only the first
    header block is parsed, nothing is extracted. None if absent."""
    import tarfile
    try:
        with tarfile.open(path, mode="r:*") as t:
            t.next()
            c = t.pax_headers.get("comment")
    except (tarfile.TarError, OSError, EOFError):
        return None
    return c if isinstance(c, str) and _COMMIT.match(c) else None


def identity_verified(src: dict, url: str, archive) -> bool:
    """The input was downloaded from the declared repository's archive endpoint and records the declared commit."""
    return url.startswith(src["repo"] + "/archive/") and archive_commit(archive) == src["commit"]


def _post(body: dict, opener) -> dict:
    req = urllib.request.Request(ENDPOINT, data=json.dumps(body).encode(), headers={"Content-Type": "application/json",
                                                                                     "User-Agent": "pdr-security-gate"})
    try:
        with opener(req, timeout=60) as r:
            data = r.read(MAX_BYTES + 1)
    except OSError as e:
        raise Inconclusive(f"advisory source unavailable: {type(e).__name__}") from None
    if len(data) > MAX_BYTES:
        raise Inconclusive("answer too large")
    try:
        out = json.loads(data)
    except ValueError:
        raise Inconclusive("answer is not JSON") from None
    if not isinstance(out, dict) or not isinstance(out.get("vulns", []), list):
        raise Inconclusive("answer shape")
    return out


def query_commit(commit: str, opener=urllib.request.urlopen) -> list[dict]:
    """Every advisory OSV lists for `commit`, all pages; any doubt raises Inconclusive."""
    vulns, token = [], None
    for _ in range(MAX_PAGES):
        body = {"commit": commit} if token is None else {"commit": commit, "page_token": token}
        out = _post(body, opener)
        vulns += out.get("vulns", [])
        token = out.get("next_page_token")
        if not token:
            return vulns
    raise Inconclusive("page limit reached")


def severity(v: dict) -> str | None:
    """The severity label the advisory database states (`database_specific.severity`); None when absent. A CVSS
    vector alone is not scored here: without a label the advisory is inconclusive and blocks (fail closed)."""
    label = str(((v.get("database_specific") or {}).get("severity") or "")).strip().capitalize()
    label = "Medium" if label == "Moderate" else label
    return label if label in SEVERITY_ORDER else None


def scan(component_key: str, src: dict, *, now: dt.datetime, opener=urllib.request.urlopen) -> bytes:
    """The supplementary record (canonical JSON bytes). Raises Inconclusive instead of writing a doubtful record."""
    validate_source(src)
    control = query_commit(src["control"]["commit"], opener)
    returned = sorted({str(v.get("id")) for v in control})
    missing = sorted(set(src["control"]["expect"]) - set(returned))
    if missing:
        raise Inconclusive(f"coverage not demonstrated: control did not return {missing}")
    found = []
    for v in query_commit(src["commit"], opener):
        if not isinstance(v, dict) or not _ID.match(str(v.get("id", ""))):
            raise Inconclusive("advisory without id")
        found.append({"id": v["id"], "aliases": sorted(str(a) for a in v.get("aliases") or []), "severity": severity(v),
                      "modified": str(v.get("modified", ""))})
    rec = {"schema": SCHEMA, "source": ENDPOINT, "component": component_key,
           "identity": {"repo": src["repo"], "tag": src["tag"], "commit": src["commit"]},
           "control": {"commit": src["control"]["commit"], "expected": sorted(src["control"]["expect"]), "returned": returned},
           "vulns": sorted(found, key=lambda x: x["id"]), "complete": True,
           "queried_at": now.astimezone(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")}
    return json.dumps(rec, sort_keys=True, separators=(",", ":")).encode()


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def evaluate(data: bytes | None, *, component_key: str, src: dict | None, p: dict, now: dt.datetime,
             triage: dict | None = None) -> tuple[bool, list[tuple[str, str]]]:
    """(identified, reasons). `identified` is True only for a complete, fresh record about exactly this source whose
    control returned every expected id. Reasons are findings to block on (Critical, untriaged High, unknown severity)."""
    if data is None or src is None:
        return False, []
    try:
        validate_source(src)
        rec = json.loads(data)
    except (Inconclusive, ValueError):
        return False, [("supplementary_inconclusive", component_key)]
    want_id = {"repo": src["repo"], "tag": src["tag"], "commit": src["commit"]}
    ctl = rec.get("control") or {}
    ok = (rec.get("schema") == SCHEMA and rec.get("source") == ENDPOINT and rec.get("component") == component_key
          and rec.get("identity") == want_id and rec.get("complete") is True
          and ctl.get("commit") == src["control"]["commit"] and set(src["control"]["expect"]) <= set(ctl.get("returned") or []))
    if not ok:
        return False, [("supplementary_inconclusive", component_key)]
    try:
        at = dt.datetime.strptime(rec["queried_at"], "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.UTC)
    except (KeyError, ValueError):
        return False, [("supplementary_inconclusive", component_key)]
    if not dt.timedelta(0) <= now - at <= dt.timedelta(hours=p["vulnerability_db"]["max_age_hours_at_approval"]):
        return False, [("supplementary_outdated", component_key)]
    reasons = []
    for v in rec.get("vulns") or []:
        sev = v.get("severity")
        if sev not in SEVERITY_ORDER:
            reasons.append(("supplementary_inconclusive", f"{component_key}: {v.get('id')} without severity"))
        elif sev in p["severity"]["block"]:
            reasons.append(("critical_present", f"{component_key}: {v.get('id')}"))
        elif sev == "High" and v.get("id") not in (triage or {}):
            reasons.append(("high_present_supplementary", f"{component_key}: {v.get('id')}"))
    return True, reasons
