"""Signed authorization contract `pdr.signed-authorization/1.3` (A24A-SIGN.1, A24A-SIGN.2, A24A-SIGN.R, doc 59; docs 46, 48, 55). pdr: security-relevant

One record authorizes **one kind** of action (`build`, `execution`, `test` or `publication`) on **one
exact artifact** (image ID, OCI index, manifest, config, platform, component hashes), bound to the
evidence of the decision (SBOM, both scans, provenance, scanner versions, DB identity), to the **exact
result records of the stages SG0-SG3** (`evidence.stages`, B1: each stage either `pass` with the SHA-256 of
its result records, or `not_applicable` with a justification code that the verifier re-derives from the
trusted policy and the record, never from the producer's word), the policy and the trusted verifier, for a
bounded time and a declared set of entry points. Version 1.0 (SIGN.1) bound only SG1 and is refused.
Version 1.1 (SIGN.2) could not name the build an SG2 record judged and is refused: 1.2 adds `artifact.build`
(`null`, or the image name and Dockerfile SHA-256 of the build), so SG4 binds every SG1, SG2 and SG3 record
to its exact subject (A24A-SIGN.R, doc 55). Version 1.2 could not tell build inputs from image components and is
refused: 1.3 (doc 59) adds `artifact.inputs` (SG0-verified build inputs that are not in the image), `artifact.built`
(components produced by the authorized build: hashed by SG3, inventoried by SG1, never from SG0) and
`evidence.supplementary_sha256` (advisory queries for components whose scanner identity is only inferred). A build
authorization never authorizes execution; an execution authorization never authorizes publication; no
security authorization replaces a cloud, budget, IAM or campaign authorization (`does_not_authorize`).

Signed bytes: the canonical JSON of the record (sorted keys, `,`/`:` separators, ASCII escapes, no
whitespace, no trailing newline). A stored record must be byte-identical to its canonical form; parsing
refuses duplicate keys, floats, NaN/Infinity, unknown or missing fields at every level, and any value
outside its declared type or pattern. The human summary is derived from the same bytes.

The agent may produce a **candidate** (`candidate()`); it never signs. Signing is done by the owner,
outside the agent's session, with `ssh-keygen -Y sign -n <NAMESPACE>` (doc 46 §9).
"""

from __future__ import annotations

import hashlib
import json
import re
import secrets

from tools.security.gate.clock import fmt_utc, parse_utc

CONTRACT = "pdr.signed-authorization/1.3"
OLD_CONTRACTS = ("pdr.signed-authorization/1.0", "pdr.signed-authorization/1.1", "pdr.signed-authorization/1.2")
MAX_INPUTS = 200
MAX_SUPPLEMENTARY = 20
MAX_RECORD = 65536
STAGES = ("SG0", "SG1", "SG2", "SG3")
MAX_STAGE_RESULTS = 64
NAMESPACE = "pdr-security-gate-authorization@v1"
KINDS = ("build", "execution", "test", "publication")
NOT_AUTHORIZED = ["budget", "campaign", "cloud", "iam"]
_HEX = re.compile(r"^[0-9a-f]{64}$")
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_ID = re.compile(r"^auth-[0-9a-f]{32}$")
_PRINCIPAL = re.compile(r"^[A-Za-z0-9._+-]{1,64}@[A-Za-z0-9.-]{1,128}$")
_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@+-]{0,199}$")
_PATH = re.compile(r"^[A-Za-z0-9_.][A-Za-z0-9_./+-]{0,299}$")
_TEXT = re.compile(r"^[ -~]{1,200}$")
_CODE = re.compile(r"^[a-z][a-z0-9_]{0,63}$")


class AuthorizationError(ValueError):
    pass


def _dupless(pairs):
    out = {}
    for k, v in pairs:
        if k in out:
            raise AuthorizationError("duplicate key")
        out[k] = v
    return out


def _no_float(s):
    raise AuthorizationError("floats are not allowed")


def _no_const(s):
    raise AuthorizationError("NaN/Infinity are not allowed")


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False).encode("ascii")


def parse(data: bytes) -> dict:
    """Strict parse; the bytes must be exactly the canonical form of the parsed value."""
    if not isinstance(data, (bytes, bytearray)) or len(data) > MAX_RECORD:
        raise AuthorizationError("record must be bytes of at most 64 KiB")
    try:
        text = bytes(data).decode("ascii")
        obj = json.loads(text, object_pairs_hook=_dupless, parse_float=_no_float, parse_constant=_no_const)
    except (UnicodeDecodeError, json.JSONDecodeError) as e:
        raise AuthorizationError("record is not ASCII JSON") from e
    if canonical(obj) != bytes(data):
        raise AuthorizationError("record is not in canonical form")
    validate(obj)
    return obj


def _keys(obj, want: set, where: str):
    if not isinstance(obj, dict):
        raise AuthorizationError(f"{where}: object expected")
    if set(obj) != want:
        raise AuthorizationError(f"{where}: fields differ (unknown: {sorted(set(obj) - want)}, missing: {sorted(want - set(obj))})")


def _match(rx, v, where):
    if not isinstance(v, str) or not rx.match(v):
        raise AuthorizationError(f"{where}: invalid value")


def validate(r: dict) -> None:
    _keys(r, {"contract", "id", "kind", "purpose", "scope", "artifact", "evidence", "policy", "verifier", "signer", "issued_at",
              "expires_at", "namespace", "does_not_authorize"}, "record")
    if r["contract"] in OLD_CONTRACTS:
        raise AuthorizationError("contracts 1.0-1.2 do not bind build inputs apart from image components; not accepted")
    if r["contract"] != CONTRACT or r["namespace"] != NAMESPACE:
        raise AuthorizationError("contract or namespace")
    _match(_ID, r["id"], "id")
    if r["kind"] not in KINDS:
        raise AuthorizationError("kind")
    _match(_TEXT, r["purpose"], "purpose")
    if r["does_not_authorize"] != NOT_AUTHORIZED:
        raise AuthorizationError("does_not_authorize must list budget, campaign, cloud, iam")
    s = r["scope"]
    _keys(s, {"entry_points", "reusable", "max_uses"}, "scope")
    if not isinstance(s["entry_points"], list) or not s["entry_points"] or len(s["entry_points"]) > 20:
        raise AuthorizationError("scope.entry_points")
    for e in s["entry_points"]:
        _match(_NAME, e, "scope.entry_points[]")
    if s["entry_points"] != sorted(set(s["entry_points"])):
        raise AuthorizationError("scope.entry_points must be sorted and unique")
    if not isinstance(s["reusable"], bool) or not (s["max_uses"] is None or (isinstance(s["max_uses"], int) and not isinstance(s["max_uses"], bool) and s["max_uses"] > 0)):
        raise AuthorizationError("scope.reusable / scope.max_uses")
    a = r["artifact"]
    _keys(a, {"image_id", "index_digest", "manifest_digest", "config_digest", "platform", "components", "built", "inputs", "build"},
          "artifact")
    for k in ("image_id", "manifest_digest", "config_digest"):
        _match(_DIGEST, a[k], f"artifact.{k}")
    if a["index_digest"] is not None:
        _match(_DIGEST, a["index_digest"], "artifact.index_digest")
    _keys(a["platform"], {"os", "architecture", "variant"}, "artifact.platform")
    _match(re.compile(r"^[a-z0-9]{1,20}$"), a["platform"]["os"], "platform.os")
    _match(re.compile(r"^[a-z0-9_]{1,20}$"), a["platform"]["architecture"], "platform.architecture")
    if a["platform"]["variant"] is not None:
        _match(re.compile(r"^[a-z0-9]{1,10}$"), a["platform"]["variant"], "platform.variant")
    if not isinstance(a["components"], dict) or len(a["components"]) > 200:
        raise AuthorizationError("artifact.components")
    for p, h in a["components"].items():
        _match(_PATH, p, "artifact.components key")
        _match(_HEX, h, "artifact.components value")
    # 1.3: `inputs` are SG0-verified build inputs absent from the image; `built` names the components the authorized
    # build produced (hashed by SG3, inventoried by SG1); every other component is an acquired binary (SG0).
    if not isinstance(a["inputs"], dict) or len(a["inputs"]) > MAX_INPUTS:
        raise AuthorizationError("artifact.inputs")
    for n, h in a["inputs"].items():
        _match(_PATH, n, "artifact.inputs key")
        _match(_HEX, h, "artifact.inputs value")
    if not isinstance(a["built"], list) or a["built"] != sorted(set(a["built"])) or not set(a["built"]) <= set(a["components"]):
        raise AuthorizationError("artifact.built: sorted unique component paths")
    if a["built"] and a["build"] is None:
        raise AuthorizationError("artifact.built needs artifact.build (only an authorized build produces components)")
    if a["build"] is not None:
        _keys(a["build"], {"image", "dockerfile_sha256"}, "artifact.build")
        _match(_NAME, a["build"]["image"], "artifact.build.image")
        _match(_HEX, a["build"]["dockerfile_sha256"], "artifact.build.dockerfile_sha256")
    ev = r["evidence"]
    _keys(ev, {"sbom_sha256", "conventional_scan_sha256", "compiled_scan_sha256", "provenance_sha256", "supplementary_sha256",
               "scanners", "db", "stages"}, "evidence")
    sup = ev["supplementary_sha256"]
    if not isinstance(sup, list) or len(sup) > MAX_SUPPLEMENTARY or sup != sorted(set(sup)):
        raise AuthorizationError("evidence.supplementary_sha256: sorted unique hashes")
    for h in sup:
        _match(_HEX, h, "evidence.supplementary_sha256[]")
    for k in ("sbom_sha256", "conventional_scan_sha256", "compiled_scan_sha256", "provenance_sha256"):
        _match(_HEX, ev[k], f"evidence.{k}")
    _keys(ev["scanners"], {"conventional", "compiled"}, "evidence.scanners")
    for k, v in ev["scanners"].items():
        _keys(v, {"name", "version"}, f"evidence.scanners.{k}")
        _match(_NAME, v["name"], "scanner name")
        _match(_NAME, v["version"], "scanner version")
    _keys(ev["db"], {"schema_version", "built", "source"}, "evidence.db")
    _match(_NAME, ev["db"]["schema_version"], "db.schema_version")
    _match(_TEXT, ev["db"]["source"], "db.source")
    parse_utc(ev["db"]["built"])
    _keys(ev["stages"], set(STAGES), "evidence.stages")
    for st, e in ev["stages"].items():
        if not isinstance(e, dict) or e.get("status") not in ("pass", "not_applicable"):
            raise AuthorizationError(f"evidence.stages.{st}: status pass or not_applicable")
        if e["status"] == "pass":
            _keys(e, {"status", "results_sha256"}, f"evidence.stages.{st}")
            rs = e["results_sha256"]
            if not isinstance(rs, list) or not 1 <= len(rs) <= MAX_STAGE_RESULTS or rs != sorted(set(rs)):
                raise AuthorizationError(f"evidence.stages.{st}.results_sha256: 1..{MAX_STAGE_RESULTS} sorted unique hashes")
            for h in rs:
                _match(_HEX, h, f"evidence.stages.{st}.results_sha256[]")
        else:
            _keys(e, {"status", "justification"}, f"evidence.stages.{st}")
            _match(_CODE, e["justification"], f"evidence.stages.{st}.justification")
    _keys(r["policy"], {"version", "sha256"}, "policy")
    _match(_NAME, r["policy"]["version"], "policy.version")
    _match(_HEX, r["policy"]["sha256"], "policy.sha256")
    _keys(r["verifier"], {"sha256"}, "verifier")
    _match(_HEX, r["verifier"]["sha256"], "verifier.sha256")
    _keys(r["signer"], {"principal"}, "signer")
    _match(_PRINCIPAL, r["signer"]["principal"], "signer.principal")
    if parse_utc(r["expires_at"]) <= parse_utc(r["issued_at"]):
        raise AuthorizationError("expires_at must follow issued_at")


def candidate(*, kind: str, purpose: str, entry_points: list[str], artifact: dict, evidence: dict, policy: dict, verifier_sha256: str,
              principal: str, issued_at, expires_at, reusable: bool = True, max_uses=None) -> bytes:
    """Producer: canonical bytes of an unsigned candidate (the agent's output for human review)."""
    rec = {"contract": CONTRACT, "id": "auth-" + secrets.token_hex(16), "kind": kind, "purpose": purpose,
           "scope": {"entry_points": sorted(set(entry_points)), "reusable": reusable, "max_uses": max_uses},
           "artifact": artifact, "evidence": evidence, "policy": {"version": policy["version"], "sha256": policy["sha256"]},
           "verifier": {"sha256": verifier_sha256}, "signer": {"principal": principal},
           "issued_at": fmt_utc(issued_at), "expires_at": fmt_utc(expires_at), "namespace": NAMESPACE,
           "does_not_authorize": list(NOT_AUTHORIZED)}
    data = canonical(rec)
    parse(data)
    return data


def summary(data: bytes) -> str:
    """Human-readable summary derived from the exact bytes to be signed (never from another source)."""
    r = parse(data)
    a, ev, p = r["artifact"], r["evidence"], r["artifact"]["platform"]
    stages = "; ".join(f"{k} {v['status']}" + (f" {','.join(x[:12] for x in v['results_sha256'])}" if v["status"] == "pass"
                                                 else f" ({v['justification']})") for k, v in sorted(ev["stages"].items()))
    plat = "/".join(x for x in (p["os"], p["architecture"], p["variant"]) if x)
    lines = [
        f"Signed-bytes SHA-256: {hashlib.sha256(data).hexdigest()}",
        f"Authorization: {r['id']}  kind: {r['kind'].upper()}  (does not authorize: {', '.join(r['does_not_authorize'])})",
        f"Purpose: {r['purpose']}",
        f"Entry points: {', '.join(r['scope']['entry_points'])}  reusable: {r['scope']['reusable']}  max uses: {r['scope']['max_uses']}",
        f"Image ID: {a['image_id']}",
        f"Index: {a['index_digest']}  Manifest: {a['manifest_digest']}  Config: {a['config_digest']}",
        f"Platform: {plat}  Components: {len(a['components'])} ({len(a['built'])} built)  Build inputs: {len(a['inputs'])}",
        "Build: " + (f"{a['build']['image']} Dockerfile {a['build']['dockerfile_sha256']}" if a["build"] else "none (prebuilt image)"),
        f"SBOM: {ev['sbom_sha256']}",
        f"Scans: conventional {ev['conventional_scan_sha256']} ({ev['scanners']['conventional']['name']} {ev['scanners']['conventional']['version']}); "
        f"compiled {ev['compiled_scan_sha256']} ({ev['scanners']['compiled']['name']} {ev['scanners']['compiled']['version']})",
        f"Vulnerability DB: {ev['db']['schema_version']} built {ev['db']['built']} from {ev['db']['source']}",
        f"Supplementary advisory scans: {len(ev['supplementary_sha256'])}",
        f"Provenance: {ev['provenance_sha256']}",
        f"Stage records: {stages}",
        f"Policy: {r['policy']['version']} {r['policy']['sha256']}  Verifier: {r['verifier']['sha256']}",
        f"Signer: {r['signer']['principal']}  Namespace: {r['namespace']}",
        f"Valid: {r['issued_at']} .. {r['expires_at']} (UTC; also bounded by DB age, policy pin and signer validity)",
        "Limits: one kind, the entry points above, this exact image ID, manifest and platform; reusable only inside the window; "
        "never cloud, budget, IAM or campaign; never a tool or another image; void if revoked",
    ]
    return "\n".join(lines) + "\n"


def main(argv=None) -> int:
    """`python3 -m tools.security.gate.authorization summary <record.json>`: the human summary of exact bytes."""
    import sys
    a = list(sys.argv[1:] if argv is None else argv)
    if len(a) != 2 or a[0] != "summary":
        print("usage: authorization summary <record.json>", file=sys.stderr)
        return 2
    with open(a[1], "rb") as f:
        data = f.read(MAX_RECORD + 1)
    try:
        sys.stdout.write(summary(data))
    except AuthorizationError as e:
        print(f"refused: {e}", file=sys.stderr)
        return 3
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
