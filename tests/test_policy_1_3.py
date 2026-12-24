"""Committed policy 1.3.0 (doc 60): what it authorizes and what it still refuses."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
from tools.security.gate import authorization as A  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import sg0_acquire as SG0  # noqa: E402
from tools.security.gate import sg2_build as SG2  # noqa: E402
from tools.security.gate import supplementary as SUP  # noqa: E402

LOCK = ROOT / "candidates" / "duckdb-d" / "lock.json"
R1_IMAGE = "pdr-candidate/duckdb-d:1.5.6"
R1_DOCKERFILE = "a5fd73416f02a395cba955ee29cdce78374c81ddfa56f309b1ac1314685c68ba"


def committed(trusted: bool = False) -> dict:
    return dict(P.load_untrusted(ROOT / P.POLICY_PATH), trusted=trusted)


class Policy13(unittest.TestCase):
    def setUp(self):
        self.pol = committed()
        self.p = self.pol["policy"]

    def test_01_contract_and_advisory_source(self):
        self.assertIn(self.p["version"], ("1.3.0", "1.4.0", "1.4.1", "1.4.2", "1.5.0", "1.5.1", "1.5.2", "1.5.3", "1.5.4", "1.5.5", "1.5.6", "1.5.7", "1.5.8", "1.5.9", "1.5.10", "1.5.11"))  # later ones (docs 64, 66, 70, 72, 74, 75, 77, 78) keep every 1.3.0 entry; 1.5.5 (doc 92) leaves R1's out during its window
        self.assertEqual(self.p["approval"]["contract"], A.CONTRACT)
        self.assertEqual(self.p["advisory_sources"], [SUP.ENDPOINT])

    def test_02_nothing_can_run_outside_one_bounded_window(self):
        self.assertIn(F.committed_state(self.p), ("inert", "run-window"))  # 1.4.1 (doc 66) opens one window
        # 1.4.0: pull authorizations are declarative candidate bases only (doc 64); without grants nothing is pulled
        self.assertEqual({a["purpose"] for a in self.p["pull_authorizations"]} - {"candidate-base"}, set())
        self.assertTrue(all(t["actions"] == [] for t in self.p["tool_authorizations"]))

    def test_03_every_r1_lock_entry_has_an_authorized_type_and_origin(self):
        pol = committed(trusted=True)
        for e in json.loads(LOCK.read_text()):
            with self.subTest(name=e["name"]):
                r = SG0.check("t", entry=e, file=Path("/nonexistent"), pol=pol, lock_trusted=True)
                self.assertEqual({x["code"] for x in r["reasons"]}, {"artifact_missing"})

    def test_04_origins_are_narrow(self):
        for name in ("source-archive", "native-tool"):
            for o in self.p["artifact_types"][name]["origins"]:
                with self.subTest(origin=o):
                    self.assertTrue(o.startswith("https://") and o.endswith("/"))
                    self.assertTrue(o.endswith(("/archive/", "/releases/download/", "/pub/source/")), o)

    def test_05_another_repository_or_origin_is_refused(self):
        pol = committed(trusted=True)
        e = json.loads(LOCK.read_text())[0]
        for url in ("https://github.com/duckdb/duckdb-pythonx/archive/x.tar.gz", "https://github.com/other-owner/duckdb/archive/x.tar.gz",
                    "http://github.com/duckdb/duckdb/archive/x.tar.gz", "https://codeload.github.com/duckdb/duckdb/tar.gz/x"):
            with self.subTest(url=url):
                r = SG0.check("t", entry=dict(e, url=url), file=Path("/nonexistent"), pol=pol, lock_trusted=True)
                self.assertIn("origin_not_authorized", {x["code"] for x in r["reasons"]})

    def test_06_build_authorization_binds_one_dockerfile(self):
        self.assertEqual([(b["image"], b["dockerfile_sha256"]) for b in F.raw_1_5_4()["build_authorizations"]][0], (R1_IMAGE, R1_DOCKERFILE))
        pol = committed(trusted=True)
        df = "FROM scratch\n"
        r = SG2.check("t", image=R1_IMAGE, dockerfile=df, pol=pol)
        self.assertIn("build_not_authorized", {x["code"] for x in r["reasons"]})
        r = SG2.check("t", image="pdr-candidate/other:1", dockerfile=df, pol=pol)
        self.assertIn("build_not_authorized", {x["code"] for x in r["reasons"]})

    def test_07_untrusted_copy_authorizes_no_build(self):
        r = SG2.check("t", image=R1_IMAGE, dockerfile="FROM scratch\n", pol=self.pol)
        self.assertIn("policy_not_trusted", {x["code"] for x in r["reasons"]})


if __name__ == "__main__":
    unittest.main()
