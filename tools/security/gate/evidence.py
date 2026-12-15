"""Publish the preventive security gate's evidence through safe_publish (A-24a-R3 §16). pdr: security-relevant

    python3 tools/security/gate/evidence.py --out docs/evidence/a24a-r3 [--static-verify verify-static.json] [--staging DIR]

Every record carries its evidence class, never mixed:
- `simulated`: stage results on synthetic fixtures (`simulated-stages.json`), the A-24a metric shape on
  synthetic data (`metrics-simulated.json`), the CI state table (`ci-states.json`);
- `static`: the policy and inventory identities (`gate-identity.json`) and, when given, the output of
  `reference_env.py verify --static` (`reference-static-verify.json`);
- `functional`: none (nothing was executed).
Sanitized with EvidenceSanitizer, verified and published by tools/security/safe_publish.py with a
MANIFEST.json (path, bytes, sha256) and provenance; diagnostic A-24a evidence is not promoted here.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from tools.security import scan_compare as SC  # noqa: E402
from tools.security.gate import CONTRACT, IMPLEMENTATION_VERSION, ci_images, contract, metrics  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import sg2_build, sg3_image, sg5_preexec  # noqa: E402

SCHEMA = "pdr.security-gate-evidence/1.0"


def _sha(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def simulated_stages(pol: dict) -> list[dict]:
    """A few stage results on synthetic inputs, to show the record shape (class: simulated)."""
    out = []
    out.append(sg2_build.check("synthetic-dockerfile", image="synthetic/app:1", dockerfile="FROM scratch\nRUN curl -o /x https://example.invalid/x\n", pol=pol))
    out.append(sg5_preexec.check("synthetic-implicit-tag", reference="synthetic/app", pol=pol, inspect=lambda r: None))
    out.append(sg5_preexec.check("synthetic-absent", reference="synthetic/app:1", pol=pol, inspect=lambda r: None))
    with tempfile.TemporaryDirectory() as d:
        bad = Path(d) / "bad.tar"
        bad.write_bytes(b"not an archive")
        out.append(sg3_image.check("synthetic-malformed-archive", archive=bad, pol=pol, expected_image_id="sha256:" + "0" * 64, expected_binaries={}))
    for r in out:
        r["evidence_class"] = "simulated"
    return out


def metrics_simulated() -> dict:
    def art(name, comps):
        return {"name": name, "sha256": hashlib.sha256(name.encode()).hexdigest(),
                "components": [{"name": n, "version": v, "cpe": f"cpe:2.3:a:x:{n}:{v}:*:*:*:*:*:*:*", "evidence": "synthetic"} for n, v in comps]}
    inv = {"schema": SC.INVENTORY_SCHEMA, "artifacts": [art("ext-http", [("libtls", "3.0"), ("libnet", "8.0")]), art("ext-pg", [("libtls", "3.0")])]}

    def m(cve, pkg, ver):
        return {"artifact": {"name": pkg, "version": ver, "type": "binary"}, "matchDetails": [{"type": "cpe-match"}],
                "vulnerability": {"id": cve, "severity": "Critical", "fix": {"state": "fixed"}, "knownExploited": [], "cvss": []}}
    ms = [m(f"CVE-0000-{i:04d}", "libtls", "3.0") for i in range(5)] + [m(f"CVE-0000-{i:04d}", "libnet", "8.0") for i in range(100, 113)]
    fs = SC.embedded(inv, {"descriptor": {"name": "synthetic"}, "matches": ms}, {})["findings"]
    return {"evidence_class": "simulated", "note": "synthetic identifiers; the A-24a shape (18 unique, 18 pairs, 23 occurrences)",
            "metrics": metrics.summarize(inv, fs)}


def build(stage: Path, static_verify: Path | None, san) -> None:
    pol = P.load_untrusted(ROOT / P.POLICY_PATH)
    files = {
        "gate-identity.json": {"evidence_class": "static", "contract": CONTRACT, "implementation": IMPLEMENTATION_VERSION,
                               "policy": {"schema": pol["policy"]["schema"], "version": pol["policy"]["version"], "sha256": pol["sha256"],
                                          "approvals_enabled": pol["policy"]["approval"]["enabled"],
                                          "build_authorizations": len(pol["policy"]["build_authorizations"]),
                                          "db_max_age_hours_at_approval": pol["policy"]["vulnerability_db"]["max_age_hours_at_approval"]},
                               "exec_path_inventory": {"version": json.loads((ROOT / "tools/security/gate/exec_paths.json").read_text())["version"],
                                                       "sha256": _sha(ROOT / "tools/security/gate/exec_paths.json")}},
        "simulated-stages.json": {"evidence_class": "simulated", "results": simulated_stages(pol)},
        "metrics-simulated.json": metrics_simulated(),
        "ci-states.json": {"evidence_class": "simulated", "states": ci_images.CONCLUSION,
                           "note": "a green images check is never an image approval"},
    }
    if static_verify:
        sv = json.loads(Path(static_verify).read_text())
        sv["evidence_class"] = "static"
        files["reference-static-verify.json"] = sv
    sources = ["tools/security/gate/evidence.py", P.POLICY_PATH, "tools/security/gate/exec_paths.json", "tools/security/gate/ci_images.py"]
    files["provenance.json"] = {"schema": SCHEMA, "generated_at": dt.datetime.now(dt.UTC).isoformat(timespec="seconds"),
                                "classes": {"simulated": "synthetic fixtures and fakes", "static": "metadata, digests and file lists only",
                                            "functional": "none: nothing was executed"},
                                "sources": [{"path": s, "sha256": _sha(ROOT / s)} for s in sources],
                                "not_promoted": "A-24a diagnostic results stay diagnostic (doc 43 §3)"}
    for name, obj in files.items():
        san.persist(obj, stage / name)
    san.persist({"sanitization": san.report(), "note": "counts per kind only"}, stage / "SANITIZATION-REPORT.json")
    entries = [{"path": f.name, "bytes": f.stat().st_size, "sha256": _sha(f)} for f in sorted(stage.iterdir())]
    (stage / "MANIFEST.json").write_text(json.dumps({"schema": SCHEMA, "entries": entries}, indent=1, sort_keys=True) + "\n")


def publish(out: Path, static_verify: Path | None = None, staging_root: Path | None = None) -> dict:
    from tools.security import safe_publish as SP
    from tools.security.evidence_sanitizer import EvidenceSanitizer
    san = EvidenceSanitizer()
    return SP.publish(lambda stage: build(stage, static_verify, san), out, san, staging_root=staging_root)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--static-verify", type=Path)
    ap.add_argument("--staging", type=Path)
    a = ap.parse_args(argv)
    res = publish(a.out, a.static_verify, a.staging)
    print(json.dumps({"files": res["files"], "bytes": res["bytes"]}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
