"""Multiset equivalence (A-11 §10): synthetic records only."""

import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools" / "images"))
import dataset_equivalence as D  # noqa: E402


def rec(**kw):
    return json.dumps(kw).encode()


X, Y = rec(resourceType="Patient", id="x"), rec(resourceType="Patient", id="y")


class Multiplicity(unittest.TestCase):
    def test_xxy_versus_xyy_is_not_equivalent(self):
        r = D.compare([X, X, Y], [X, Y, Y])
        self.assertFalse(r["equal"])
        self.assertEqual((r["records_a"], r["records_b"]), (3, 3))
        self.assertTrue(r["same_distinct_set"])
        self.assertEqual((r["missing_in_b"], r["extra_in_b"]), (1, 1))

    def test_set_or_distinct_would_have_been_wrong(self):
        self.assertEqual(set([X, X, Y]), set([X, Y, Y]))  # why sets are not used

    def test_duplicates_in_another_order_are_equivalent(self):
        self.assertTrue(D.compare([X, Y, X], [X, X, Y])["equal"])

    def test_missing_and_additional_records(self):
        r = D.compare([X, X, Y], [X, Y])
        self.assertEqual((r["equal"], r["missing_in_b"], r["extra_in_b"]), (False, 1, 0))
        r = D.compare([X, Y], [X, Y, Y])
        self.assertEqual((r["equal"], r["missing_in_b"], r["extra_in_b"]), (False, 0, 1))

    def test_value_difference(self):
        self.assertFalse(D.compare([rec(id="x", gender="male")], [rec(id="x", gender="female")])["equal"])

    def test_type_difference(self):
        for a, b in ((1, "1"), (1, 1.0), (True, 1), ("true", True)):
            with self.subTest(a=a, b=b):
                self.assertFalse(D.compare([rec(v=a)], [rec(v=b)])["equal"])

    def test_null_versus_absent_and_null_versus_empty(self):
        self.assertFalse(D.compare([rec(id="x", v=None)], [rec(id="x")])["equal"])
        self.assertFalse(D.compare([rec(v=None)], [rec(v="")])["equal"])

    def test_array_order_is_semantically_relevant(self):
        self.assertFalse(D.compare([rec(name=["a", "b"])], [rec(name=["b", "a"])])["equal"])

    def test_semantic_versus_binary(self):
        a = [b'{"id":"x","resourceType":"Patient"}']
        b = [b'{ "resourceType": "Patient", "id": "x" }']
        self.assertTrue(D.compare(a, b, "semantic")["equal"])
        self.assertFalse(D.compare(a, b, "binary")["equal"])

    def test_unparseable_lines_fail_never_skipped(self):
        with self.assertRaises(D.Unparseable):
            D.compare([X, b"{broken"], [X])


if __name__ == "__main__":
    unittest.main()
