"""A-26 phase 1.2: cumulative registry of authorized source transitions (adversarial, synthetic)."""
import copy
import hashlib
import json
import tempfile
import unittest
from pathlib import Path

from tools.checks import source_transitions as ST

H = [hashlib.sha256(f"v{i}".encode()).hexdigest() for i in range(4)]


def _registry(n=2):
    ts, prev = [], ST.origin_digest(H[0])
    for i in range(1, n + 1):
        t = {"seq": i, "from": H[i - 1], "to": H[i], "authorized_by": f"owner brief X-{i}", "reason": f"change {i}"}
        t["prev"] = prev
        prev = ST.digest(t)
        ts.append(t)
    return {"schema": ST.SCHEMA, "sources": [{"path": "tool.py", "origin": {"sha256": H[0], "recorded_in": "prov.json"},
                                              "transitions": ts}]}


class SourceTransitions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)
        (self.root / "prov.json").write_text(json.dumps({"sources": [{"path": "tool.py", "sha256": H[0]}]}))

    def tearDown(self):
        self.tmp.cleanup()

    def errs(self, reg, current=H[2]):
        return ST.validate(reg, self.root, {"tool.py": current})

    def test_1_authorized_chain_is_accepted(self):
        self.assertEqual(self.errs(_registry()), [])

    def test_2_unauthorized_transition_current_hash_not_declared(self):
        e = self.errs(_registry(), current=H[3])
        self.assertTrue(any("not the last authorized hash" in x for x in e), e)

    def test_3_historical_transition_altered(self):
        reg = _registry()
        reg["sources"][0]["transitions"][0]["reason"] = "rewritten later"
        self.assertTrue(any("chain broken" in x for x in self.errs(reg)))
        reg = _registry()
        reg["sources"][0]["transitions"][0]["to"] = H[3]  # rewrite an intermediate hash
        e = self.errs(reg)
        self.assertTrue(any("does not continue" in x for x in e) and any("chain broken" in x for x in e), e)

    def test_4_removed_transition_breaks_continuity(self):
        reg = _registry()
        del reg["sources"][0]["transitions"][0]
        e = self.errs(reg)
        self.assertTrue(any("seq" in x for x in e) and any("does not continue" in x for x in e), e)

    def test_5_origin_must_match_the_historical_evidence(self):
        reg = _registry()
        reg["sources"][0]["origin"]["sha256"] = H[3]
        self.assertTrue(any("differs from the hash recorded" in x for x in self.errs(reg)))

    def test_6_automatic_authorization_is_refused(self):
        for auth in ("", "builder", "auto-generated from current hash", "generated"):
            reg = _registry()
            t = reg["sources"][0]["transitions"][1]
            t["authorized_by"] = auth
            t["prev"] = ST.digest(reg["sources"][0]["transitions"][0])
            with self.subTest(auth=auth):
                self.assertTrue(any("not human" in x for x in self.errs(reg)))

    def test_7_reason_must_be_specific_per_transition(self):
        reg = _registry()
        ts = reg["sources"][0]["transitions"]
        ts[1]["reason"] = ts[0]["reason"]
        ts[1]["prev"] = ST.digest(ts[0])
        self.assertTrue(any("reason repeats" in x for x in self.errs(reg)))

    def test_8_repeated_hash_cycle_is_refused(self):
        reg = _registry()
        reg["sources"][0]["transitions"][1]["to"] = H[0]
        self.assertTrue(any("repeats an earlier hash" in x for x in self.errs(reg, current=H[0])))

    def test_9_accepted_only_for_the_exact_pair(self):
        reg = _registry()
        (self.root / "tool.py").write_bytes(b"v2")  # sha256 == H[2]
        self.assertTrue(ST.accepted(reg, "tool.py", H[0], H[2], self.root))
        self.assertFalse(ST.accepted(reg, "tool.py", H[0], H[1], self.root))  # an intermediate is not current
        self.assertFalse(ST.accepted(reg, "tool.py", H[1], H[2], self.root))  # unknown origin
        bad = copy.deepcopy(reg)
        bad["schema"] = "x"
        self.assertFalse(ST.accepted(bad, "tool.py", H[0], H[2], self.root))

    def test_10_builder_never_writes_or_derives_the_registry(self):
        src = (ST.ROOT / "tools/images/duckdb_static_evidence.py").read_text()
        self.assertNotIn("def superseded", src)
        self.assertNotIn("current_sha256", src)
        self.assertNotRegex(src, r"(import|from)\s+tools\.checks")  # does not import the checker or its chain helpers
        self.assertNotIn("origin_digest", src)
        # the registry path is used only as a provenance source (hashed, read), never opened for writing
        self.assertNotRegex(src, r"open\([^)]*TRANSITIONS[^)]*[\"']w")
        self.assertNotRegex(src, r"TRANSITIONS[^\n]*write_text")

    def test_11_real_registry_is_valid_and_matches_the_tool(self):
        reg = json.loads((ST.ROOT / ST.REGISTRY).read_text())
        self.assertEqual(ST.validate(reg), [])
        src = reg["sources"][0]
        self.assertEqual(src["origin"]["sha256"][:8], "3f9a7b7d")  # A-25 recorded version, preserved
        self.assertEqual([t["to"][:8] for t in src["transitions"]][:2], ["1ff75523", "aadf798b"])
        cur = ST.sha256_file(ST.ROOT / src["path"])
        self.assertTrue(ST.accepted(reg, src["path"], src["origin"]["sha256"], cur))
        self.assertFalse(ST.accepted(reg, src["path"], src["origin"]["sha256"], H[1]))


if __name__ == "__main__":
    unittest.main()
