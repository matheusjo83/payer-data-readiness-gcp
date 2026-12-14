"""tools/security/scan_compare.py (A-24a-R2 §4.3; doc 43 §5): offline analysis of previously produced
scan artifacts. Synthetic fixtures only: no Docker, no scanner, no image, no analysed binary."""

import gzip
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.security import scan_compare as SC  # noqa: E402

DB = {"status": {"built": "2026-01-01T00:00:00Z", "schemaVersion": "v6.1.10", "from": "https://example.invalid/db.tar.zst"}}


def match(cve, pkg, ver, sev, kind="exact-direct-match", fix="fixed", cvss=(), kev=False, typ="deb"):
    return {"artifact": {"name": pkg, "version": ver, "type": typ},
            "matchDetails": [{"type": kind}],
            "vulnerability": {"id": cve, "severity": sev, "fix": {"state": fix, "versions": ["9.9"] if fix == "fixed" else []},
                              "knownExploited": [{"cve": cve}] if kev else [],
                              "cvss": [{"source": s, "version": "3.1", "metrics": {"baseScore": b}} for s, b in cvss]},
            "relatedVulnerabilities": []}


def scan(*matches, db=DB, version="0.122.1"):
    return {"descriptor": {"name": "grype", "version": version, "db": db}, "matches": list(matches)}


INVENTORY = {"schema": SC.INVENTORY_SCHEMA, "artifacts": [
    {"name": "ext-a", "sha256": "a" * 64, "components": [
        {"name": "openssl", "version": "3.6.0", "cpe": "cpe:2.3:a:openssl:openssl:3.6.0:*:*:*:*:*:*:*", "evidence": "version string"},
        {"name": "libpq", "version": None, "cpe": None, "evidence": "symbols only"}]},
    {"name": "ext-b", "sha256": "b" * 64, "components": [
        {"name": "curl", "version": "8.17.0", "cpe": "cpe:2.3:a:haxx:curl:8.17.0:*:*:*:*:*:*:*", "evidence": "build path"}]},
    {"name": "ext-c", "sha256": "c" * 64, "components": [
        {"name": "roaring", "version": None, "cpe": None, "evidence": "manifest only"}]}]}


class Images(unittest.TestCase):
    def test_new_removed_unchanged(self):
        b = scan(match("CVE-1", "libx", "1", "High"), match("CVE-2", "liby", "1", "Low"))
        c = scan(match("CVE-1", "libx", "1", "High"), match("CVE-3", "libz", "2", "Critical", kev=True))
        r = SC.compare_images(b, c, {})
        self.assertTrue(r["same_scanner_and_db"])
        self.assertEqual(r["unchanged"], 1)
        self.assertEqual([f["id"] for f in r["new_in_candidate"]["findings"]], ["CVE-3"])
        self.assertEqual([f["id"] for f in r["removed_in_candidate"]["findings"]], ["CVE-2"])
        self.assertEqual(r["new_in_candidate"]["kev"], ["CVE-3"])
        self.assertEqual(r["candidate"]["critical"], ["CVE-3"])

    def test_different_database_is_flagged(self):
        other = {"status": dict(DB["status"], built="2026-02-01T00:00:00Z")}
        self.assertFalse(SC.compare_images(scan(), scan(db=other), {})["same_scanner_and_db"])
        self.assertFalse(SC.compare_images(scan(), scan(version="0.1"), {})["same_scanner_and_db"])

    def test_package_added_and_removed(self):
        sb = {"packages": [{"SPDXID": "SPDXRef-DocumentRoot", "name": "root"}, {"SPDXID": "x", "name": "a", "versionInfo": "1"}]}
        sc = {"packages": [{"SPDXID": "y", "name": "b", "versionInfo": "2"}]}
        r = SC.compare_images(scan(), scan(), {}, sb, sc)
        self.assertEqual(r["packages"], {"added": ["b@2"], "removed": ["a@1"]})

    def test_nothing_is_suppressed(self):
        ms = [match(f"CVE-{i}", "p", "1", s) for i, s in enumerate(SC.SEVERITIES)]
        r = SC.compare_images(scan(), scan(*ms), {})
        self.assertEqual(r["candidate"]["total"], len(SC.SEVERITIES))
        self.assertTrue(all(f["applicability"] == SC.NOT_ASSESSED for f in r["new_in_candidate"]["findings"]))


class MatchKindAndSeverity(unittest.TestCase):
    def test_match_kind(self):
        self.assertEqual(SC.match_kind(match("C", "p", "1", "Low", kind="cpe-match")), "cpe")
        self.assertEqual(SC.match_kind(match("C", "p", "1", "Low")), "package")

    def test_vendor_divergence(self):
        m = match("CVE-9", "curl", "8.17.0", "Critical", kind="cpe-match", cvss=[("adp", 9.8)])
        f = SC.finding(m, {"CVE-9": {"severity": "Low", "source": "vendor advisory"}})
        self.assertTrue(f["severity_divergence"])
        self.assertEqual(f["severity"], "Critical", "the scanner severity is kept, never lowered")
        g = SC.finding(match("CVE-8", "x", "1", "Critical", cvss=[("nvd", 9.8)]), {})
        self.assertFalse(g["severity_divergence"])

    def test_cvss_source_divergence(self):
        f = SC.finding(match("CVE-7", "x", "1", "Critical", cvss=[("a", 9.8), ("b", 5.8)]), {})
        self.assertTrue(f["severity_divergence"])

    def test_buckets(self):
        self.assertEqual([SC.cvss_bucket(s) for s in (9.0, 7.0, 4.0, 0.1, 0.0, None)],
                         ["Critical", "High", "Medium", "Low", "Negligible", "Unknown"])


class Embedded(unittest.TestCase):
    def test_sbom_keeps_unidentified_visible(self):
        doc = SC.cyclonedx(INVENTORY)
        self.assertEqual(sorted(c["name"] for c in doc["components"]), ["curl", "openssl"])
        unid = json.loads(doc["metadata"]["properties"][0]["value"])
        self.assertEqual(sorted(u["component"] for u in unid), ["libpq", "roaring"])

    def test_per_artifact_and_unidentified(self):
        s = scan(match("CVE-A", "openssl", "3.6.0", "Critical", kind="cpe-match"),
                 match("CVE-B", "curl", "8.17.0", "High", kind="cpe-match"))
        r = SC.embedded(INVENTORY, s, {})
        self.assertEqual(r["per_artifact"]["ext-a"]["critical"], ["CVE-A"])
        self.assertEqual(r["per_artifact"]["ext-b"]["by_severity"]["High"], 1)
        self.assertEqual(r["per_artifact"]["ext-c"]["total"], 0)
        self.assertEqual(r["per_artifact"]["ext-c"]["components"], [], "an artifact with only unidentified components is not clean")
        self.assertEqual(len(r["unidentified"]), 2)
        self.assertEqual(r["all"]["by_match"], {"cpe": 2})

    def test_inventory_schema_enforced(self):
        with self.assertRaises(ValueError):
            SC.cyclonedx({"schema": "other", "artifacts": []})
        bad = {"schema": SC.INVENTORY_SCHEMA, "artifacts": [{"name": "x", "components": [{"name": "y"}]}]}
        with self.assertRaises(ValueError):
            SC.check_inventory(bad)


class Cli(unittest.TestCase):
    def test_cli_reads_gz_and_never_calls_docker(self):
        src = (ROOT / "tools/security/scan_compare.py").read_text()
        for forbidden in ("subprocess", "docker", "urllib", "socket", "build_and_scan"):
            self.assertNotIn(f"import {forbidden}", src)
        with tempfile.TemporaryDirectory() as d:
            d = Path(d)
            with gzip.open(d / "b.json.gz", "wt") as f:
                json.dump(scan(match("CVE-1", "a", "1", "High")), f)
            (d / "c.json").write_text(json.dumps(scan()))
            r = subprocess.run([sys.executable, "-I", str(ROOT / "tools/security/scan_compare.py"), "images", "--baseline-scan",
                                str(d / "b.json.gz"), "--candidate-scan", str(d / "c.json"), "--out", str(d / "r.json")],
                               capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads((d / "r.json").read_text())["removed_in_candidate"]["by_severity"]["High"], 1)


if __name__ == "__main__":
    unittest.main()
