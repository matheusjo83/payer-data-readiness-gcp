"""Individual triage of findings whose severity the scanner does not know (gate 1.10.0, doc 71). pdr: security-relevant

A scanner reports `Unknown` when its feed carries no score. That is missing information, not a low risk: SG1 blocks
every such finding unless an entry of the candidate's triage file evaluates exactly that finding. A missing, null or
unrecognised severity is Unknown too (`scan_compare.normalize`).

The entry does not state a severity to be believed. It names the **raw official records** (CVE Program and NVD API
answers, committed with the candidate, each by SHA-256); the severity is computed here from their bytes and from what
the scanner itself carries for the related identifiers. The highest value wins. So:

- Critical in any source blocks (`critical_present`), and so does known exploitation (`kev_present`), whatever the
  entry says and even without an entry;
- the entry's classification must equal the computed one, and a disagreement between sources must be explained;
- no usable score (none, CVSS v2 only, a record not published, rejected or disputed), a missing source, an old or
  altered record, a wrong identifier, package or version, or a repeated justification: refused.

An accepted entry is not a remediation and not a risk acceptance: SG4 still needs the human approval, and the result
lists every accepted entry with its sources. Offline and pure: the caller supplies the bytes; the online collector is
`tools/security/severity_evidence.py`. Provider- and candidate-neutral.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re

from tools.security import scan_compare as SC

SCHEMA = "pdr.unknown-severity-triage/1.0"
SOURCES = {"cve": "https://cveawg.mitre.org/api/cve/{cve}",
           "nvd": "https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve}"}
EVIDENCE_DIR = "security/candidates/evidence/"
MAX_AGE = dt.timedelta(days=7)  # a record without a score today can be scored tomorrow
MAX_BYTES = 2 << 20
MIN_TEXT = 80
FIELDS = {"schema", "id", "package", "version", "cves", "classification", "evidence", "divergence", "justification"}
EVIDENCE_FIELDS = {"cve", "source", "path", "sha256", "retrieved_at"}
_CVE = re.compile(r"^CVE-[0-9]{4}-[0-9]{4,19}$")
_HEX = re.compile(r"^[0-9a-f]{64}$")
_PATH = re.compile(r"^security/candidates/evidence/[a-z0-9][a-z0-9-]*/[A-Za-z0-9][A-Za-z0-9._-]*\.json$")
_RANK = {"Negligible": 0, "Low": 1, "Medium": 2, "High": 3, "Critical": 4}
_CVSS_KEY = re.compile(r"^cvss(?:Metric)?V(2|3|4)(?:_?[0-9])?$")


class Refused(Exception):
    def __init__(self, code: str, detail: str):
        self.code, self.detail = code, detail
        super().__init__(f"{code}: {detail}")


def _invalid(detail: str) -> Refused:
    return Refused("unknown_severity_evidence_invalid", detail)


def _inconclusive(detail: str) -> Refused:
    return Refused("unknown_severity_inconclusive", detail)


def is_entry(value) -> bool:
    """An entry of this module: it never counts as the triage of a High finding."""
    return isinstance(value, dict) and str(value.get("schema", "")).startswith("pdr.unknown-severity-triage/")


def evidence_paths(triage: dict) -> list[str]:
    """The evidence files the entries name, for the caller to read from the run's commit. Only well-formed paths."""
    out = set()
    for v in triage.values():
        if is_entry(v) and isinstance(v.get("evidence"), list):
            out |= {e["path"] for e in v["evidence"] if isinstance(e, dict) and isinstance(e.get("path"), str) and _PATH.match(e["path"])}
    return sorted(out)


# -- official records -------------------------------------------------------------------------------
def _pairs(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise ValueError("duplicate key")
        out[k] = v
    return out


def _const(_):
    raise ValueError("NaN or Infinity")


def _load(data: bytes) -> dict:
    if not isinstance(data, bytes) or len(data) > MAX_BYTES:
        raise _invalid("record missing or too large")
    try:
        out = json.loads(data.decode("utf-8"), object_pairs_hook=_pairs, parse_constant=_const)
    except (ValueError, RecursionError):
        raise _invalid("record is not strict JSON") from None
    if not isinstance(out, dict):
        raise _invalid("record shape")
    return out


def _time(s) -> dt.datetime:
    try:
        t = dt.datetime.fromisoformat(str(s).replace("Z", "+00:00"))
    except ValueError:
        raise _invalid("timestamp") from None
    return t if t.tzinfo else t.replace(tzinfo=dt.UTC)  # NVD answers in UTC without a suffix


def _label(cvss: dict) -> str:
    """Severity of one CVSS v3 or v4 object: the worse of its score's band and its own label."""
    score = cvss.get("baseScore")
    if isinstance(score, bool) or not isinstance(score, (int, float)) or not 0 <= score <= 10:
        raise _invalid("CVSS base score")
    band = SC.cvss_bucket(score)
    named = SC.normalize(cvss.get("baseSeverity"))
    return max((band, named), key=lambda s: _RANK.get(s, -1))


def _metrics(metrics) -> tuple[list[str], bool, bool]:
    """(severities, v2 seen, exploited) of a list of CVE-record metrics. Unusable shapes refuse."""
    sev, v2, exploited = [], False, False
    if not isinstance(metrics, list):
        raise _invalid("metrics shape")
    for m in metrics:
        if not isinstance(m, dict):
            raise _invalid("metrics shape")
        for k, v in m.items():
            hit = _CVSS_KEY.match(k)
            if hit and not isinstance(v, dict):
                raise _invalid("CVSS shape")
            if hit and hit.group(1) == "2":
                v2 = True
            elif hit:
                sev.append(_label(v))
            elif k.lower().startswith("cvss"):
                raise _inconclusive(f"unsupported metric {k[:40]}")
            elif k == "other" and isinstance(v, dict):
                c = v.get("content")
                if str(v.get("type", "")).lower() == "kev":
                    exploited = True
                if isinstance(c, dict):
                    if str(c.get("value", "")).strip().lower() == "critical":  # a vendor's label without a score
                        sev.append("Critical")
                    opts = c.get("options")
                    for o in opts if isinstance(opts, list) else []:
                        if isinstance(o, dict) and str(o.get("Exploitation", "")).lower() == "active":
                            exploited = True
    return sev, v2, exploited


def read_cve(data: bytes, cve: str) -> dict:
    d = _load(data)
    meta, cont = d.get("cveMetadata"), d.get("containers")
    if not isinstance(meta, dict) or not isinstance(cont, dict) or not isinstance(cont.get("cna"), dict) or meta.get("cveId") != cve:
        raise _invalid(f"not the CVE record of {cve}")
    if meta.get("state") != "PUBLISHED":
        raise _inconclusive(f"{cve}: record state {str(meta.get('state'))[:20]}")
    if "disputed" in [str(t).lower() for t in cont["cna"].get("tags") or []]:
        raise _inconclusive(f"{cve}: disputed")
    adp = cont.get("adp", [])
    if not isinstance(adp, list) or not all(isinstance(a, dict) for a in adp):
        raise _invalid("adp shape")
    sev, v2, exploited = [], False, False
    for c in [cont["cna"], *adp]:
        s, o, e = _metrics(c.get("metrics", []))
        sev, v2, exploited = sev + s, v2 or o, exploited or e
    return {"severities": sev, "v2_only": v2 and not sev, "exploited": exploited, "answered_at": None}


def read_nvd(data: bytes, cve: str) -> dict:
    d = _load(data)
    vs = d.get("vulnerabilities")
    if d.get("format") != "NVD_CVE" or d.get("totalResults") != 1 or not isinstance(vs, list) or len(vs) != 1 or \
            not isinstance(vs[0], dict) or not isinstance(vs[0].get("cve"), dict) or vs[0]["cve"].get("id") != cve:
        raise _invalid(f"not the NVD answer for {cve}")
    c = vs[0]["cve"]
    if str(c.get("vulnStatus")) == "Rejected" or "disputed" in [str(t).lower() for x in c.get("cveTags") or [] if isinstance(x, dict)
                                                               for t in x.get("tags") or []]:
        raise _inconclusive(f"{cve}: rejected or disputed in NVD")
    metrics = c.get("metrics")
    if not isinstance(metrics, dict):
        raise _invalid("NVD metrics shape")
    sev, v2 = [], False
    for k, ms in metrics.items():
        hit = _CVSS_KEY.match(k)
        if not isinstance(ms, list) or not all(isinstance(m, dict) for m in ms):
            raise _invalid("NVD metrics shape")
        if hit and hit.group(1) == "2":
            v2 = True
        elif hit:
            for m in ms:
                if not isinstance(m.get("cvssData"), dict):
                    raise _invalid("NVD CVSS shape")
                sev.append(_label(m["cvssData"]))
        elif k.lower().startswith("cvss"):
            raise _inconclusive(f"unsupported metric {k[:40]}")
    return {"severities": sev, "v2_only": v2 and not sev, "exploited": bool(c.get("cisaExploitAdd")), "answered_at": _time(d.get("timestamp"))}


READERS = {"cve": read_cve, "nvd": read_nvd}


# -- what the scanner says --------------------------------------------------------------------------
def unknown_matches(scans: list[dict | None]) -> dict[tuple, dict]:
    """Every (id, package, version) reported with an unknown severity, from the raw matches: ids, severities the
    scanner carries for the related identifiers, and whether any of them is known to be exploited."""
    out: dict[tuple, dict] = {}
    for scan in scans:
        for m in (scan or {}).get("matches", []):
            v, a = m["vulnerability"], m["artifact"]
            if SC.normalize(v.get("severity")) != "Unknown":
                continue
            x = out.setdefault((str(v["id"]), str(a["name"]), str(a["version"])), {"cves": set(), "severities": [], "kev": False})
            for r in [v, *(m.get("relatedVulnerabilities") or [])]:
                if _CVE.match(str(r.get("id"))):
                    x["cves"].add(r["id"])
                x["kev"] = x["kev"] or bool(r.get("knownExploited"))
                named = SC.normalize(r.get("severity"))
                x["severities"] += [named] if named != "Unknown" else []
                for c in r.get("cvss") or []:
                    if not str(c.get("version", "")).startswith("2"):
                        s = SC.cvss_bucket((c.get("metrics") or {}).get("baseScore"))
                        x["severities"] += [s] if s != "Unknown" else []
    return out


def _worst(severities) -> str:
    return max(severities, key=_RANK.__getitem__)


# -- one finding ------------------------------------------------------------------------------------
def evaluate(finding: tuple, seen: dict, entry, evidence: dict, *, block: set, now: dt.datetime) -> dict:
    """The accepted evaluation of one Unknown finding, or Refused. `evidence`: path -> bytes of the run's commit."""
    fid, package, version = finding
    name = f"{fid}|{package}"
    if seen["kev"]:
        raise Refused("kev_present", f"{name}: known exploited (scanner)")
    if seen["severities"] and _worst(seen["severities"]) in block:
        raise Refused("critical_present", f"{name}: {_worst(seen['severities'])} for a related identifier (scanner)")
    if entry is None:
        raise Refused("unknown_severity_not_evaluated", name)
    if not is_entry(entry) or entry["schema"] != SCHEMA or set(entry) != FIELDS:
        raise _invalid(f"{name}: not a complete {SCHEMA} entry")
    if (entry["id"], entry["package"], entry["version"]) != finding:
        raise _invalid(f"{name}: the entry is about another id, package or version")
    if not seen["cves"]:
        raise _inconclusive(f"{name}: the scanner relates no CVE, so no official record can classify it")
    if not isinstance(entry["cves"], list) or entry["cves"] != sorted(seen["cves"]):
        raise _invalid(f"{name}: cves must be exactly those the scanner relates to the finding")
    if not isinstance(entry["evidence"], list) or not all(isinstance(e, dict) and set(e) == EVIDENCE_FIELDS for e in entry["evidence"]):
        raise _invalid(f"{name}: evidence fields")
    if sorted((str(e["cve"]), str(e["source"])) for e in entry["evidence"]) != sorted((c, s) for c in seen["cves"] for s in SOURCES):
        raise _invalid(f"{name}: one record per CVE and official source ({', '.join(sorted(SOURCES))})")
    by_source, found, exploited, critical = [], [], [], []
    problem = None
    for e in sorted(entry["evidence"], key=lambda e: (e["cve"], e["source"])):
        what = f"{name}: {e['source']} record of {e['cve']}"
        data = evidence.get(e["path"]) if isinstance(e["path"], str) and _PATH.match(e["path"]) else None
        if data is None:
            raise _invalid(f"{what}: file missing")
        if not _HEX.match(str(e["sha256"])) or hashlib.sha256(data).hexdigest() != e["sha256"]:
            raise _invalid(f"{what}: hash differs")
        try:
            r = READERS[e["source"]](data, e["cve"])
        except Refused as x:
            problem = problem or Refused(x.code, f"{what}: {x.detail}")  # after Critical and KEV of the other records
            continue
        at = _time(e["retrieved_at"])
        if r["answered_at"] is not None and abs(r["answered_at"] - at) > dt.timedelta(hours=1):
            problem = problem or _invalid(f"{what}: retrieved_at is not the time of the answer")
        if not dt.timedelta(0) <= now - (r["answered_at"] or at) <= MAX_AGE:
            problem = problem or _invalid(f"{what}: older than {MAX_AGE.days} days, or in the future")
        exploited += [e["cve"]] if r["exploited"] else []
        critical += [e["cve"]] if set(r["severities"]) & block else []
        if r["v2_only"]:
            problem = problem or _inconclusive(f"{what}: CVSS v2 only")
        found += r["severities"]
        by_source.append({"cve": e["cve"], "source": e["source"], "sha256": e["sha256"], "severities": sorted(set(r["severities"]))})
    if exploited:
        raise Refused("kev_present", f"{name}: {exploited[0]} is reported as exploited")
    if critical:
        raise Refused("critical_present", f"{name}: {critical[0]} is Critical in an official record")
    if problem:
        raise problem
    for c in sorted(seen["cves"]):
        if not any(x["severities"] for x in by_source if x["cve"] == c):
            raise _inconclusive(f"{name}: no official score for {c}")
    every = found + seen["severities"]
    worst = _worst(every)
    if entry["classification"] != worst:
        raise _invalid(f"{name}: classified {str(entry['classification'])[:20]}, the sources say {worst}")
    split = len(set(every)) > 1
    text = entry["divergence"]
    if split != isinstance(text, str) or (split and len(text.strip()) < MIN_TEXT) or (not split and text is not None):
        raise _invalid(f"{name}: {'the sources disagree and the divergence is not explained' if split else 'divergence must be null'}")
    if not isinstance(entry["justification"], str) or len(entry["justification"].strip()) < MIN_TEXT:
        raise _invalid(f"{name}: individual justification of at least {MIN_TEXT} characters")
    return {"id": fid, "package": package, "version": version, "cves": sorted(seen["cves"]), "classification": worst,
            "divergent": split, "sources": by_source, "scanner_severities": sorted(set(seen["severities"]))}


def check(scans: list[dict | None], triage: dict, evidence: dict, *, block: set, now: dt.datetime) -> tuple[list[tuple[str, str]], dict]:
    """(blocking reasons, evidence block) for every Unknown finding of the scans."""
    reasons, accepted, texts = [], [], {}
    found = unknown_matches(scans)
    for f in sorted(found):
        key = f"{f[0]}|{f[1]}"
        try:
            if f[0] in triage:
                raise _invalid(f"{key}: a key without a package is generic")
            entry = triage.get(key)
            ok = evaluate(f, found[f], entry, evidence, block=block, now=now)
            text = " ".join(entry["justification"].lower().split())
            if texts.setdefault(text, ok["cves"]) != ok["cves"]:
                raise _invalid(f"{key}: the justification repeats another finding's")
            accepted.append(ok)
        except Refused as e:
            reasons.append((e.code, e.detail))
    return reasons, {"found": len(found), "accepted": accepted}
