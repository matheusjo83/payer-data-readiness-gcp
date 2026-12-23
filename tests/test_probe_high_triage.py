"""Triage of the High findings of the probe base (doc 69): complete, individual, bound to the assessed components, and
never an exemption for a finding that has a fix, is new, or is Critical. Offline: committed evidence only."""

from __future__ import annotations

import gzip
import json
import re
import subprocess
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
from test_phase0_pulls_probe import ProbePipeline, ProbeTools  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402

SPECS = ROOT / "security" / "candidates"
TRIAGE = json.loads((SPECS / "probe-b2.triage.json").read_text())
ENTRIES = {k: v for k, v in TRIAGE.items() if "|" in k}
INVENTORY = json.loads((ROOT / "docs/evidence/v0.3.0/images/vulnerability-inventory.json").read_text())["entries"]
HIGH = [x for x in INVENTORY if "python-base" in x["images"] and x["severity"] == "High"]
FIXABLE = {"CVE-2026-107493", "CVE-2026-107494", "CVE-2026-107496", "CVE-2026-121482", "CVE-2026-124709", "CVE-2026-136270",
           "CVE-2026-84243", "CVE-2026-84786", "CVE-2026-88823", "CVE-2026-95691", "CVE-2026-95692"}  # doc 69 §4


def finding(cve: str, package: str, version: str, severity: str = "High") -> dict:
    m = F.match(cve, package, version, severity)
    m["artifact"]["type"] = "deb"
    return m


class Scanned(ProbeTools):
    def __init__(self, matches):
        super().__init__()
        self.matches = matches

    def scan(self, tool, target, mount, db):
        return json.dumps(F.scan(*(self.matches if target.startswith("docker-archive:") else []))).encode()


class Content(unittest.TestCase):
    def test_01_reconciles_the_89_occurrences(self):
        self.assertEqual((len(HIGH), len({x["id"] for x in HIGH})), (89, 28))
        fixed = [x for x in HIGH if x["fix_state"] == "fixed"]
        self.assertEqual((len(fixed), {x["id"] for x in fixed}), (31, FIXABLE))
        self.assertEqual(set(ENTRIES), {f"{x['id']}|{x['package']}" for x in HIGH if x["fix_state"] != "fixed"})
        self.assertEqual((len(ENTRIES), len({k.split("|")[0] for k in ENTRIES})), (58, 17))

    def test_02_no_blanket_key(self):
        """SG1 also accepts a bare CVE as key, which would cover every package: none is used."""
        other = set(TRIAGE) - set(ENTRIES)
        self.assertEqual(other, {"_about", "_base", "_assessed_at", "_scan", "_run_conditions", "_assessments"})

    def test_03_every_cve_has_its_own_justification(self):
        a = TRIAGE["_assessments"]
        self.assertEqual(set(a), {k.split("|")[0] for k in ENTRIES})
        self.assertEqual(len({x["justification"] for x in a.values()}), 17)
        for cve, x in a.items():
            with self.subTest(cve=cve):
                self.assertIn(x["class"], ("code_absent", "not_reached"))
                self.assertGreater(len(x["justification"]), 80)
                self.assertTrue(x["fix"] and x["r1_reuse"] and all(u.endswith(cve) for u in x["evidence"]))
                holding = {k.split("|")[1] for k, v in ENTRIES.items() if k.startswith(cve + "|") and v["vulnerable_code_in_package"]}
                self.assertEqual(holding, set(x["code_in"]))
                self.assertEqual(x["class"] == "code_absent", not x["code_in"])

    def test_04_bound_to_the_base_and_versions(self):
        """SG1 compares no version. If the base or a version changes, this fails and the triage must be redone."""
        froms = re.findall(r"(?m)^FROM (\S+)", (ROOT / "candidates/probe-b2/Dockerfile").read_text())
        self.assertEqual(froms, [TRIAGE["_base"]])
        with gzip.open(ROOT / "docs/evidence/v0.3.0/images/sbom/python-base.spdx.json.gz") as f:
            sbom = {(p["name"], p.get("versionInfo")) for p in json.load(f)["packages"]}
        names = {n for n, _ in sbom}
        for k, v in ENTRIES.items():
            self.assertIn((k.split("|")[1], v["version"]), sbom)
        self.assertFalse(names & {"acl", "locales", "perl", "perl-modules-5.40", "libstdc++-14-dev"})  # the "code absent" arguments

    def test_05_only_the_probe_uses_it(self):
        self.assertEqual(json.loads((SPECS / "probe-b2.json").read_text())["triage"], "security/candidates/probe-b2.triage.json")
        self.assertIsNone(json.loads((SPECS / "duckdb-d.json").read_text())["triage"])  # R1: no reuse without its own review

    def test_06_the_probe_loads_none_of_the_affected_modules(self):
        code = ("import runpy,sys; runpy.run_path(sys.argv[1], run_name='probe'); "
                "print([m for m in ('sqlite3','_sqlite3','ssl','_ssl','_hashlib','curses','_curses','readline') if m in sys.modules])")
        r = subprocess.run([sys.executable, "-I", "-c", code, str(ROOT / "candidates/probe-b2/probe.py")], capture_output=True, text=True, timeout=60)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "[]"), r.stderr)


class Gate(ProbePipeline):
    """The committed triage through the unchanged pipeline and SG1."""

    def refusal(self, matches) -> str:
        with self.assertRaises(BP.PipelineError) as cm:
            self.run_bp(tools=Scanned(matches))
        self.assertEqual(cm.exception.code, "stage_refused")
        return str(cm.exception)

    def test_01_history_still_refused_for_the_fixable_ones(self):
        msg = self.refusal([finding(x["id"], x["package"], x["version"]) for x in HIGH])
        self.assertIn("high_not_evaluated: 11 unique", msg)
        self.assertNotIn("critical_present", msg)

    def test_02_only_the_assessed_ones_pass(self):
        made, _ = self.run_bp(tools=Scanned([finding(x["id"], x["package"], x["version"]) for x in HIGH if x["fix_state"] != "fixed"]))
        self.assertTrue(made["record"])

    def test_03_new_high_other_package_or_critical_still_refuse(self):
        self.assertIn("high_not_evaluated: 1 unique", self.refusal([finding("CVE-2026-120664", "libssl3t64", "3.5.9-1~deb13u1")]))
        self.assertIn("high_not_evaluated: 1 unique", self.refusal([finding("CVE-2026-95619", "another-package", "1")]))
        self.assertIn("critical_present: 1 unique", self.refusal([finding("CVE-2026-9538", "perl-base", "5.40.1-6+deb13u1", "Critical")]))


for _name in [n for n in dir(ProbePipeline) if n.startswith("test_")]:  # inherited setUp only
    if _name not in vars(Gate):
        setattr(Gate, _name, None)
del ProbePipeline

if __name__ == "__main__":
    unittest.main()
