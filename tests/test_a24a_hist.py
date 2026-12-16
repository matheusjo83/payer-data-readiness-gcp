"""A24A-HIST: classification of the historical EEF-scan findings (synthetic fixtures) and published evidence."""
import gzip
import hashlib
import io
import json
import subprocess
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

from tools.evidence import hist_findings as H

ROOT = Path(__file__).resolve().parents[1]
EV = ROOT / "docs/evidence/a24a-hist"
F = {"path": "x.json", "kind": "sensitive value"}


class Builder(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.d = Path(self.tmp.name)
        self.rules = H.gcp_rules()

    def tearDown(self):
        self.tmp.cleanup()

    def r(self, detail, value, pre, post="", path="x.json", private=()):
        return H.rule_for({**F, "path": path, "detail": detail}, value, pre, post, set(private))

    def test_1_ipv4_versions_are_false_positives_and_addresses_are_not(self):
        self.assertEqual(self.r("ipv4", "2.13.4.2", '"suggestedVersion": "'), "IP-VERSION")
        self.assertEqual(self.r("ipv4", "1.3.1.2", "advisories/zlib-"), "IP-VERSION")
        self.assertEqual(self.r("ipv4", "21.0.13.1", '"x": "openjdk ', "+2-1"), "IP-VERSION")
        self.assertEqual(self.r("ipv4", "198.18.0.7", "address-1 ", path="docs/evidence/v0.1.0/price-snapshots/p.txt"),
                         "IP-DOC-EXAMPLE")
        self.assertIsNone(self.r("ipv4", "198.18.0.7", "connected to "))  # no rule: inconclusive

    def test_2_other_false_positive_rules_need_their_exact_context(self):
        self.assertEqual(self.r("12-digit number (possible project number)", "111111111111", '"update-download-timeout": '),
                         "N12-TIMEOUT")
        self.assertIsNone(self.r("12-digit number (possible project number)", "111111111111", '"project": "'))
        self.assertEqual(self.r("secret assignment", "passwd:3.6.7:*", '"referenceLocator":"cpe:2.3:a:base_'), "SECRET-CPE")
        self.assertIsNone(self.r("secret assignment", "password=abcdefgh123", '"env": "'))
        self.assertEqual(self.r("email", "hibernate@7.2.1.test", "pkg:maven/x/"), "EMAIL-PKG-VERSION")

    def test_3_identifier_rules(self):
        self.assertEqual(self.r("email", "cve@cna.test", '"source": "'), "EMAIL-CNA")
        self.assertEqual(self.r("email", "a@list.test", '"urls": ["https://lists.test/archives/list/'), "EMAIL-IN-URL")
        self.assertEqual(self.r("email", "m@pkg.test", '"supplier":"Person: Maint ('), "EMAIL-SPDX")
        self.assertEqual(self.r("resource uuid", "0" * 8 + "-0000-4000-8000-" + "0" * 12, '"source": "'), "UUID-CNA")
        self.assertEqual(self.r("resource uuid", "u", "https://anchore.com/syft/image/in/api.tar-"), "UUID-SYFT-NAMESPACE")
        self.assertEqual(self.r("resource uuid", "u", "gs://<spike-bucket>/s01/t/ducklake-"), "UUID-DUCKLAKE-OBJECT")
        self.assertIsNone(self.r("resource uuid", "u", '"operation": "'))

    def test_4_private_identifier_wins(self):
        self.assertEqual(self.r("email", "owner@mail.test", '"source": "', private={"owner@mail.test"}),
                         "OWNER-IDENTIFIER")

    def test_5_worst_class_and_archive_metadata(self):
        tar = self.d / "a.tar.gz"
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, user in (("ok.txt", "root"), ("who.txt", "someone")):
                ti = tarfile.TarInfo(name)
                ti.size, ti.uname, ti.gname = 2, user, user
                tf.addfile(ti, io.BytesIO(b"{}"))
        tar.write_bytes(buf.getvalue())
        ok = H.classify(self.d, {"path": "a.tar.gz!ok.txt", "kind": "archive owner metadata", "detail": "root"}, self.rules, set())
        bad = H.classify(self.d, {"path": "a.tar.gz!who.txt", "kind": "archive owner metadata", "detail": "x"}, self.rules, set())
        self.assertEqual((ok["class"], bad["class"]), ("non_sensitive_identifier", "inconclusive"))
        (self.d / "v.json").write_text('{"fixed_in": ["2.13.4.2"], "ip": "connected to 198.18.0.7"}')
        mixed = H.classify(self.d, {"path": "v.json", "kind": "sensitive value", "detail": "ipv4"}, self.rules, set())
        self.assertEqual(mixed["class"], "inconclusive")
        self.assertEqual(mixed["rules"], {"IP-VERSION": 1, "UNEXPLAINED": 1})

    def test_6_gzip_name_and_values_through_gzip(self):
        g = self.d / "r.json.gz"
        raw = io.BytesIO()
        with gzip.GzipFile(filename="r.json", mode="wb", fileobj=raw, mtime=0) as z:
            z.write(b'{"suggestedVersion": "6.9.4.2"}')
        g.write_bytes(raw.getvalue())
        c = H.classify(self.d, {"path": "r.json.gz", "kind": "gzip original filename metadata", "detail": ""}, self.rules, set())
        self.assertEqual(c["rules"], {"GZ-NAME-PUBLISHED": 1})
        v = H.classify(self.d, {"path": "r.json", "kind": "sensitive value", "detail": "ipv4"}, self.rules, set())
        self.assertEqual((v["class"], v["values"]), ("false_positive_proven", 1))

    def test_7_scan_runs_the_pinned_command_and_hashes_lines(self):
        ev = self.d / "docs/evidence"
        ev.mkdir(parents=True)
        (ev / "a.json").write_text('{"fixed_in": ["2.13.4.2"]}\n')
        lines, rc, count = H.scan(self.d, ROOT)
        self.assertEqual((lines, rc, count), (["docs/evidence/a.json: sensitive value ipv4"], 1, "1 finding(s)"))
        self.assertEqual(H.set_sha(lines), hashlib.sha256(b"docs/evidence/a.json: sensitive value ipv4\n").hexdigest())
        self.assertEqual(H.parse(lines[0]), {"path": "docs/evidence/a.json", "kind": "sensitive value", "detail": "ipv4"})


def _line(r):
    return f"{r['path']}: {r['kind']} {r['detail']}"


class Published(unittest.TestCase):
    def load(self, n):
        return json.loads((EV / n).read_text())

    def test_1_manifest_and_sanitization(self):
        m = self.load("MANIFEST.json")
        self.assertEqual(sorted(e["path"] for e in m["entries"]), sorted(p.name for p in EV.iterdir() if p.name != "MANIFEST.json"))
        for e in m["entries"]:
            self.assertEqual(hashlib.sha256((EV / e["path"]).read_bytes()).hexdigest(), e["sha256"], e["path"])
        self.assertEqual(self.load("SANITIZATION-REPORT.json")["sanitization"]["replacements"], {})

    def test_2_set_hash_recomputes_from_rows(self):
        s = self.load("scope.json")
        rows = self.load("findings.json")["rows"]
        self.assertEqual(len(rows), 132)
        self.assertEqual([r["id"] for r in rows], [f"H{i:03d}" for i in range(1, 133)])
        sha = hashlib.sha256("".join(_line(r) + "\n" for r in rows).encode()).hexdigest()
        self.assertEqual(sha, "73a7656d5b59080935940623107b04f7719e0d28d9f0e0ecfc47de83af3d1c1e")
        self.assertTrue(s["identical_across_commits"])
        for run in s["runs"]:
            self.assertEqual((run["set_sha256"], run["findings"], run["exit_code"]), (sha, 132, 1))

    def test_3_every_finding_classified_no_exposure_no_inconclusive(self):
        c = self.load("classification.json")
        self.assertEqual(sum(c["classes"].values()), 132)
        self.assertEqual((c["classes"]["confirmed_exposure"], c["classes"]["inconclusive"], c["unexplained_values"]), (0, 0, 0))
        self.assertGreaterEqual(c["private_identifiers_checked"], 1)
        rows = self.load("findings.json")["rows"]
        self.assertTrue(all(set(r["rules"]) <= set(H.RULES) for r in rows))

    def test_4_historical_versus_current(self):
        h = self.load("scope.json")["historical_vs_current"]
        self.assertEqual(h["findings_in_evidence_added_after_v0.4.0"], 0)
        self.assertEqual(sum(v["findings"] for v in h["introducing_commits"].values()), 132)

    def test_5_published_evidence_has_no_findings(self):
        r = subprocess.run([sys.executable, "-I", str(ROOT / "tools/eef/eef.py"), "scan", str(EV)], capture_output=True, text=True)
        self.assertEqual((r.returncode, r.stdout.strip()), (0, "0 finding(s)"))


if __name__ == "__main__":
    unittest.main()
