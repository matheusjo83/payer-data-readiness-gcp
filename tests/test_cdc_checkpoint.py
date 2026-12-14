"""CDC checkpoint comparator (A-24a §7, delivered in A-24a-R2; doc 43 §2). Offline unit tests on simulated
fixtures only: no Docker, no image, no DuckDB extension, no database. The comparator is not wired into
the functional matrix campaign in this delivery."""

import copy
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.equivalence import adversarial_cdc, adversarial_checkpoint  # noqa: E402
from tools.equivalence import checkpoint as CK  # noqa: E402
from tools.equivalence import states as S  # noqa: E402


class AdversarialSet(unittest.TestCase):
    def test_all_scenarios_as_expected(self):
        out = adversarial_checkpoint.run_all()
        self.assertTrue(out["all_as_expected"], [(r["id"], r["state"]) for r in out["results"] if not r["ok"]])
        self.assertEqual(out["scenarios"], 14)
        counts = {}
        for r in out["results"]:
            counts[r["expected"]] = counts.get(r["expected"], 0) + 1
        self.assertEqual(counts, {S.DIVERGENT: 8, S.EQUIVALENT: 2, S.INCONCLUSIVE: 4})

    def test_deterministic(self):
        self.assertEqual(json.dumps(adversarial_checkpoint.run_all(), sort_keys=True),
                         json.dumps(adversarial_checkpoint.run_all(), sort_keys=True))

    def test_a23_adversarial_set_unchanged(self):
        pub = json.loads((ROOT / "docs/evidence/equivalence-0.5-02/adversarial-cdc-simulated.json").read_text())
        self.assertEqual(adversarial_cdc.run_all()["digest"], pub["digest"])
        self.assertEqual(pub["scenarios"], 14)


class Descriptor(unittest.TestCase):
    def test_no_absolute_lsn_in_descriptor(self):
        d = CK.side_view(adversarial_checkpoint.side(offset=10**12), None)
        self.assertNotIn(str(10**12 + 100), json.dumps(d))
        self.assertEqual(d["checkpoint_position"], "at_or_after_last_event")
        self.assertEqual(d["snapshot_boundary"], "equals_snapshot_rows")

    def test_big_int_lsn_rendering(self):
        t = adversarial_checkpoint.side()
        t[CK.STATE]["rows"][0]["last_commit_lsn"] = {"int": str(2**60)}
        self.assertEqual(CK.descriptor(t)["events_after_checkpoint"], 0)

    def test_other_instance_same_relations_is_equivalent(self):
        a = adversarial_checkpoint.view(adversarial_checkpoint.side())
        b = adversarial_checkpoint.view(adversarial_checkpoint.side(offset=987654))
        self.assertEqual(CK.compare(a, b)["state"], S.EQUIVALENT)

    def test_without_replay_evidence_is_inconclusive(self):
        a = CK.side_view(adversarial_checkpoint.side(), None)
        b = CK.side_view(adversarial_checkpoint.side(offset=987654), None)
        self.assertEqual(CK.compare(a, b)["state"], S.INCONCLUSIVE)

    def test_absent_state_on_both_sides_is_inconclusive(self):
        t = adversarial_checkpoint.side()
        del t[CK.STATE]
        v = adversarial_checkpoint.view(t)
        self.assertEqual(CK.compare(v, copy.deepcopy(v))["state"], S.INCONCLUSIVE)

    def test_missing_anchors_are_unknown_not_invented(self):
        t = adversarial_checkpoint.side()
        t.pop(CK.ANCHORS, None)
        d = CK.descriptor(t)
        self.assertEqual(d["checkpoint_vs_source_wal"], CK.UNKNOWN)
        self.assertEqual(d["pending_changes"], CK.UNKNOWN)


class NotWiredIntoTheCampaign(unittest.TestCase):
    """A-24a-R2 §4.2: no functional activation of B-CDC-CHECKPOINT in this delivery."""

    def test_matrix_and_spec_do_not_use_it(self):
        self.assertNotIn("B-CDC-CHECKPOINT", (ROOT / "tools/equivalence/matrix.py").read_text())
        self.assertNotIn("B-CDC-CHECKPOINT", (ROOT / "tools/equivalence/matrix_spec.json").read_text())
        self.assertNotIn("cdc-anchors", (ROOT / "tools/equivalence/extract.py").read_text())


if __name__ == "__main__":
    unittest.main()
