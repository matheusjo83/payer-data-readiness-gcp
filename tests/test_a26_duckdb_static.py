"""A-26 phase 1: DuckDB static evidence builder (synthetic fixtures; published evidence consistency)."""
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from tools.images import duckdb_static_evidence as DE

OSSL_PAGE = """<html><body>
<h3>CVE-2026-90001</h3> Severity <b>High</b> Published at 1 October 2026 Title X
Affected from 4.0.0 before 4.0.2 from 3.6.0 before 3.6.4 from 3.5.0 before 3.5.8 References ...
<h3>CVE-2026-90002</h3> Severity Low Published at 2 November 2026 Title Y
Affected from 3.6.0 before 3.6.5 References ...
<h3>CVE-2026-90003</h3> Severity Moderate Published at 3 November 2026 Title Z
Affected from 3.5.0 before 3.5.9 References ...
</body></html>"""

PG_PAGE = """<table>
<tr><td>CVE-2026-90010 Announcement</td><td>18, 17</td><td>18.4, 17.10</td><td>client 8.8 AV:N</td><td>libpq lo_* overwrite more details</td></tr>
<tr><td>CVE-2026-90011 Announcement</td><td>18, 17</td><td>18.7, 17.12</td><td>core server 7.5 AV:N</td><td>server issue more details</td></tr>
<tr><td>CVE-2026-90012 Announcement</td><td>17</td><td>17.9</td><td>core server 5.0 AV:N</td><td>old line only more details</td></tr>
</table>"""

CURL = [{"id": "CURL-CVE-2026-90020", "aliases": ["CVE-2026-90020"], "database_specific": {"severity": "Low"},
         "affected": [{"ranges": [{"type": "SEMVER", "events": [{"introduced": "8.0.0"}, {"fixed": "8.20.1"},
                                                                {"introduced": "8.21.0"}, {"fixed": "8.23.0"}]}],
                       "versions": ["8.17.0", "8.21.0"]}]},
        {"id": "CURL-CVE-2026-90021", "aliases": ["CVE-2026-90021"], "database_specific": {"severity": "Medium"},
         "affected": [{"ranges": [{"type": "SEMVER", "events": [{"introduced": "8.22.0"}, {"fixed": "8.24.0"}]}],
                       "versions": ["8.22.0", "8.23.0"]}]}]


def _match(vid, name, ver, sev, fix=()):
    return {"vulnerability": {"id": vid, "severity": sev, "fix": {"versions": list(fix)}},
            "artifact": {"name": name, "version": ver}}


class Parsers(unittest.TestCase):
    def test_1_openssl_page(self):
        advs = DE.openssl_advisories(OSSL_PAGE)
        self.assertEqual([a["id"] for a in advs], ["CVE-2026-90001", "CVE-2026-90002", "CVE-2026-90003"])
        self.assertEqual({a["id"] for a in DE.openssl_affecting(advs, "3.6.3")}, {"CVE-2026-90001", "CVE-2026-90002"})
        self.assertEqual({a["id"] for a in DE.openssl_affecting(advs, "3.6.4")}, {"CVE-2026-90002"})
        self.assertEqual(DE.openssl_affecting(advs, "3.6.5"), [])

    def test_2_curl_versions(self):
        a = DE.curl_affecting(CURL, "8.17.0")
        self.assertEqual(a, [{"id": "CVE-2026-90020", "vendor_severity": "Low", "first_fix_after": "8.20.1"}])
        self.assertEqual(DE.curl_affecting(CURL, "8.21.0")[0]["first_fix_after"], "8.23.0")
        self.assertEqual([x["id"] for x in DE.curl_affecting(CURL, "8.23.0")], ["CVE-2026-90021"])
        self.assertEqual(DE.curl_affecting(CURL, "8.24.0"), [])

    def test_3_postgresql_page(self):
        advs = DE.postgresql_advisories(PG_PAGE)
        self.assertEqual([a["fixed_18_minor"] for a in advs], [4, 7, None])
        self.assertEqual(advs[0]["component"], "client")
        self.assertEqual(advs[0]["cvss"], 8.8)
        self.assertEqual({a["id"] for a in DE.postgresql_affecting(advs, 3)}, {"CVE-2026-90010", "CVE-2026-90011"})
        self.assertEqual({a["id"] for a in DE.postgresql_affecting(advs, 4)}, {"CVE-2026-90011"})
        self.assertEqual(DE.postgresql_affecting(advs, 7), [])

    def test_4_reconcile_units_and_statuses(self):
        grype = {"matches": [_match("CVE-2026-8924", "curl", "8.17.0", "Critical", ["8.21.0"]),
                             _match("CVE-2026-90099", "openssl", "3.6.3", "Critical", ["3.6.4"]),
                             _match("CVE-2026-90011", "postgresql", "18.3", "High"),
                             _match("CVE-2026-90010", "postgresql", "18.3", "High"),
                             _match("CVE-2026-90077", "postgresql", "18.3", "High")]}
        curl = [{"id": "CURL-CVE-2026-8924", "aliases": ["CVE-2026-8924"], "database_specific": {"severity": "Low"},
                 "affected": [{"ranges": [{"type": "SEMVER", "events": [{"introduced": "8.0.0"}, {"fixed": "8.20.1"}]}],
                               "versions": ["8.17.0"]}]}]
        r = DE.reconcile(grype, "x", curl, [], DE.postgresql_advisories(PG_PAGE), {"CVE-2026-90099"})
        self.assertEqual(r["critical_total"], 2)
        self.assertIn("vulnerability x component", r["unit"])
        rows = {x["id"]: x for x in r["critical"]}
        self.assertEqual(rows["CVE-2026-8924"]["r1_status"], "CONFIRMED")
        self.assertEqual(rows["CVE-2026-8924"]["vendor_first_fix_after_version"], "8.20.1")
        self.assertTrue(rows["CVE-2026-90099"]["kev"])
        self.assertTrue(rows["CVE-2026-90099"]["r1_status"].startswith("not assessed"))
        self.assertEqual(r["kev_any_severity"], ["CVE-2026-90099"])
        self.assertEqual(r["postgresql_cpe_high_by_vendor_component"], {"core": 1, "client": 1, "not on the vendor page": 1})

    def test_5_r1_statuses_match_doc_43_totals(self):
        c = {}
        for s in DE.R1_STATUS.values():
            k = s.split(" ")[0]
            c[k] = c.get(k, 0) + 1
        self.assertEqual(c, {"CONFIRMED": 9, "N/A-DEMONSTRATED": 8, "applicability": 1})

    def test_6_libpq_markers_kept_by_name(self):
        local = {"postgres_scanner": {"libpq_markers": [
            "OAUTHBEARER", "OAuth bearer token for PostgreSQL OAUTHBEARER authentication. Takes priority over the PGOAUTHTOKEN environment variable",
            "no OAuth flows are available (try installing the libpq-oauth package)", "scram_client_key"]}}
        m = DE.libpq_markers(local)["postgres_scanner"]["libpq_markers"]
        self.assertEqual(m["markers_found"], ["OAUTHBEARER", "libpq-oauth", "scram_client_key"])
        self.assertTrue(m["oauth_option_help_text_present"])
        from tools.security.evidence_sanitizer import EvidenceSanitizer
        san = EvidenceSanitizer()
        with tempfile.TemporaryDirectory() as t:
            san.persist(DE.libpq_markers(local), Path(t) / "x.json")
        self.assertEqual(san.report()["replacements"], {})

    def test_7_recommendation_and_decisions(self):
        self.assertEqual(DE.MATRIX["recommendation"]["main"], "D")
        alts = {a["id"]: a for a in DE.ALTERNATIVES}
        self.assertEqual(set(alts), set("ABCDEF"))
        self.assertIn("separate human decision", alts["C"]["decision_needed"])
        for a in DE.ALTERNATIVES:
            for field in ("viability", "critical_expected", "trust", "equivalence", "decision_needed"):
                self.assertIn(field, a)
        self.assertEqual(set(DE.MATRIX["rows"]), set("ABCDEF"))
        self.assertTrue(all(len(r) == len(DE.MATRIX["criteria"]) for r in DE.MATRIX["rows"].values()))

    def test_8_published_evidence_is_consistent(self):
        d = DE.ROOT / "docs/evidence/a26-duckdb-static"
        if not d.exists():
            self.skipTest("evidence not published")
        m = json.loads((d / "MANIFEST.json").read_text())
        for e in m["entries"]:
            self.assertEqual(hashlib.sha256((d / e["path"]).read_bytes()).hexdigest(), e["sha256"], e["path"])
        prov = json.loads((d / "provenance.json").read_text())
        self.assertEqual(prov["classes"]["new-scan"], "none")
        for s in prov["sources"]:
            self.assertEqual(hashlib.sha256((DE.ROOT / s["path"]).read_bytes()).hexdigest(), s["sha256"], s["path"])
        h = json.loads((d / "historical-reconciliation.json").read_text())["results"]
        self.assertEqual([r["critical_total"] for r in h], [18, 11])
        self.assertEqual([r["kev_any_severity"] for r in h], [[], []])
        self.assertEqual(json.loads((d / "SANITIZATION-REPORT.json").read_text())["sanitization"]["replacements"], {})
        sup = json.loads((d / "superseded-sources.json").read_text())["sources"][0]
        self.assertEqual(sup["current_sha256"],
                         hashlib.sha256((DE.ROOT / sup["path"]).read_bytes()).hexdigest())


if __name__ == "__main__":
    unittest.main()
