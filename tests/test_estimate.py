"""Offline tests of the cost estimator (standard library only)."""

import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "cost"))

import estimate  # noqa: E402


class EvaluateTests(unittest.TestCase):
    def test_arithmetic_over_params(self):
        self.assertAlmostEqual(estimate.evaluate("a * (b + 1) / 2", {"a": 4, "b": 1}), 4.0)

    def test_rejects_calls_and_attributes(self):
        for expr in ("__import__('os')", "a.real", "[1]", "a ** 2"):
            with self.subTest(expr=expr), self.assertRaises(estimate.ModelError):
                estimate.evaluate(expr, {"a": 1})

    def test_unknown_parameter(self):
        with self.assertRaises(estimate.ModelError):
            estimate.evaluate("missing * 2", {})


class ModelTests(unittest.TestCase):
    def setUp(self):
        self.result = estimate.run(ROOT / "cost" / "cost-model.json", [])

    def test_every_price_key_is_from_an_official_snapshot(self):
        for sc in self.result["scenarios"].values():
            for line in sc["lines"]:
                self.assertEqual(line["price_status"], "confirmed-official-page", line["name"])

    def test_c1_fits_its_allocation_with_contingency(self):
        c1 = self.result["scenarios"]["c1_smoke"]
        self.assertTrue(c1["within_allocation"])
        self.assertGreater(c1["margin"], 0.25, "C1 margin below the USD 0.25 safety floor")

    def test_contingency_is_applied(self):
        c1 = self.result["scenarios"]["c1_smoke"]
        self.assertAlmostEqual(c1["total"], c1["subtotal"] * 1.30, places=2)

    def test_override_changes_the_result_and_can_fail_the_gate(self):
        over = estimate.run(ROOT / "cost" / "cost-model.json", ["c1_smoke.window_h=48"])
        self.assertFalse(over["scenarios"]["c1_smoke"]["within_allocation"])

    def test_bad_override(self):
        with self.assertRaises(estimate.ModelError):
            estimate.run(ROOT / "cost" / "cost-model.json", ["c1_smoke.nope=1"])

    def test_main_exit_code_on_overrun(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp) / "e.json"
            code = estimate.main(["--set", "c1_smoke.pipeline_h=40", "--json", str(out)])
            self.assertEqual(code, 1)
            self.assertIn("c1_smoke", json.loads(out.read_text())["scenarios"])


if __name__ == "__main__":
    unittest.main()
