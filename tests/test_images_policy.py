"""Image security policy, deduplicated inventory and deployment gate (A-09 §6; doc 27)."""

from __future__ import annotations

import datetime as dt
import gzip
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "images"))
import gate  # noqa: E402
import inventory  # noqa: E402

POLICY = json.loads((ROOT / "tools" / "images" / "policy.json").read_text())
TODAY = dt.date(2026, 12, 11)


def match(vid, pkg, ver, sev, typ="deb", fix="fixed", kev=False, path="/usr/lib/x"):
    return {"vulnerability": {"id": vid, "severity": sev, "namespace": "debian:distro:debian:13",
                              "fix": {"state": fix, "versions": ["9"] if fix == "fixed" else []},
                              "knownExploited": kev, "epss": [{"epss": 0.5, "percentile": 0.9}], "cvss": []},
            "artifact": {"name": pkg, "version": ver, "type": typ, "locations": [{"path": path}]},
            "relatedVulnerabilities": []}


def write_gz(p: Path, obj):
    p.parent.mkdir(parents=True, exist_ok=True)
    with gzip.GzipFile(str(p), "wb", mtime=0) as f:
        f.write(json.dumps(obj).encode())


def sbom(*pkgs):
    return {"packages": [{"SPDXID": f"SPDXRef-{n}", "name": n, "versionInfo": v,
                          "externalRefs": [{"referenceType": "purl", "referenceLocator": f"pkg:deb/debian/{n}@{v}"}]}
                         for n, v in pkgs]}


class InventoryTest(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        summary = {"tools": {}, "upstream": {"commit": "x"}, "images": [
            {"name": "python-base", "derived_from": None, "sbom": "sbom/python-base.spdx.json.gz", "image_id": "a"},
            {"name": "pipeline", "derived_from": "python-base", "sbom": "sbom/pipeline.spdx.json.gz", "image_id": "b"}]}
        (self.d / "images-summary.json").write_text(json.dumps(summary))
        shared = match("CVE-1", "libz", "1.0", "Critical", kev=True)
        write_gz(self.d / "scan/python-base.grype.json.gz", {"matches": [shared, match("CVE-2", "libq", "2", "High")]})
        write_gz(self.d / "scan/pipeline.grype.json.gz", {"matches": [
            shared, match("CVE-2", "libq", "2", "High"), match("CVE-3", "jar", "5", "Critical", typ="java-archive", path="/opt/a.jar"),
            match("CVE-4", "x", "1", "Medium")]})
        write_gz(self.d / "sbom/python-base.spdx.json.gz", sbom(("libz", "1.0"), ("libq", "2")))
        write_gz(self.d / "sbom/pipeline.spdx.json.gz", sbom(("libz", "1.0"), ("libq", "3"), ("make", "4")))

    def inv(self, triage=None):
        return inventory.build(self.d, triage or {}, POLICY)

    def test_entries_are_deduplicated_across_images(self):
        inv = self.inv()
        self.assertEqual(inv["distinct"], {"Critical": 2, "High": 1})
        shared = next(e for e in inv["entries"] if e["id"] == "CVE-1")
        self.assertEqual(shared["images"], ["pipeline", "python-base"])
        self.assertEqual(shared["origin"]["pipeline"], "inherited from python-base")
        self.assertEqual(inv["occurrences_per_image"]["pipeline"]["Critical"], 2)
        self.assertEqual(inv["known_exploited"], ["CVE-1 libz"])
        self.assertEqual(inv["lower_severities_occurrences"], {"Medium": 1})

    def test_untriaged_is_never_silently_not_applicable(self):
        e = next(e for e in self.inv()["entries"] if e["id"] == "CVE-3")
        self.assertEqual((e["triage"]["applicability"], e["triage"]["status"]), ("untriaged", "open (visible)"))
        self.assertEqual(e["origin"]["pipeline"], "added by this image")
        self.assertEqual(e["ecosystem"], "java")
        t = self.inv({"CVE-3|jar": {"applicability": "low", "status": "open", "mitigation": "isolation"}})
        e = next(e for e in t["entries"] if e["id"] == "CVE-3")
        self.assertEqual(e["triage"]["mitigation"], "isolation")

    def test_derived_versus_base(self):
        d = self.inv()["derived_vs_base"]["pipeline"]
        self.assertEqual((d["added"], d["removed"], d["changed"]), (1, 0, 1))


class GateTest(unittest.TestCase):
    def inv(self):
        return {"occurrences_per_image": {"pipeline": {}}, "entries": [
            {"id": "CVE-9", "package": "p", "version": "1", "severity": "Critical", "images": ["pipeline"]},
            {"id": "CVE-8", "package": "q", "version": "1", "severity": "High", "images": ["pipeline"]}]}

    def policy(self, **kw):
        p = json.loads(json.dumps(POLICY))
        p.update(kw)
        return p

    def exc(self, **kw):
        x = {"id": "CVE-9", "image": "pipeline", "package": "p", "version": "1", "scope": "pipeline only",
             "justification": "j", "exposure": "e", "compensating_control": "c", "owner": "owner",
             "review_by": "2027-01-31", "closure_criterion": "fixed release", "approved_by": "owner, A-10"}
        x.update(kw)
        return x

    def test_a_critical_blocks_a_candidate_and_high_does_not(self):
        r = gate.evaluate(self.inv(), self.policy(), TODAY)
        self.assertEqual(r["verdicts"]["pipeline"]["verdict"], "blocked")
        self.assertEqual(r["verdicts"]["pipeline"]["blocking"], ["CVE-9 p 1"])
        self.assertEqual(r["errors"], [])

    def test_only_a_specific_approved_unexpired_exception_unblocks(self):
        r = gate.evaluate(self.inv(), self.policy(exceptions=[self.exc()]), TODAY)
        self.assertTrue(r["verdicts"]["pipeline"]["verdict"].startswith("pass"))
        self.assertIn("not a security approval", r["verdicts"]["pipeline"]["verdict"])
        for bad, why in ((self.exc(approved_by=""), "missing"), (self.exc(package=""), "missing"),
                         (self.exc(review_by="2026-12-01"), "expired"), (self.exc(version="2"), "matches no finding"),
                         (self.exc(image="api"), "matches no finding")):
            with self.subTest(why=why):
                r = gate.evaluate(self.inv(), self.policy(exceptions=[bad]), TODAY)
                self.assertTrue(any(why in e for e in r["errors"]), r["errors"])
                self.assertEqual(r["verdicts"]["pipeline"]["verdict"], "blocked")

    def test_deployable_while_blocked_is_a_policy_error(self):
        r = gate.evaluate(self.inv(), self.policy(deployable={"images": ["pipeline"]}), TODAY)
        self.assertTrue(any("deployable pipeline" in e for e in r["errors"]))

    def test_enforce_fails_a_blocked_image(self):
        with tempfile.TemporaryDirectory() as t:
            p = Path(t) / "inv.json"
            p.write_text(json.dumps(self.inv()))
            self.assertEqual(gate.main(["--inventory", str(p), "--today", "2026-12-11"]), 0)
            self.assertEqual(gate.main(["--inventory", str(p), "--today", "2026-12-11", "--enforce", "pipeline"]), 1)

    def test_committed_policy_authorizes_nothing_and_has_no_generic_exception(self):
        self.assertEqual(POLICY["deployable"]["images"], [])
        self.assertEqual(POLICY["exceptions"], [])
        self.assertIn("Critical", POLICY["gate"]["block_severities"])


if __name__ == "__main__":
    unittest.main()


class SyntheaEquivalenceMethod(unittest.TestCase):
    """A-10 §13: the dataset criterion is a multiset (multiplicity kept), not a set."""

    def test_sorted_hash_and_counter_keep_multiplicity(self):
        import collections
        import hashlib
        a = [b"x", b"y", b"y"]
        b = [b"y", b"x", b"x"]  # same set, different multiplicity
        sh = lambda lines: hashlib.sha256(b"\n".join(sorted(lines))).hexdigest()  # noqa: E731
        self.assertEqual(set(a), set(b))
        self.assertNotEqual(sh(a), sh(b))
        self.assertNotEqual(collections.Counter(a), collections.Counter(b))
        self.assertEqual(sh(a), sh([b"y", b"y", b"x"]))

    def test_recorded_evidence_says_multiset_equal(self):
        import json
        d = json.loads((Path(__file__).resolve().parents[1] / "docs/evidence/v0.3.0/images/synthea-equivalence.json").read_text())
        self.assertTrue(d["multiset_check"]["all_equal_3_runs"])
        self.assertEqual(d["multiset_check"]["records_total"], 609078)
