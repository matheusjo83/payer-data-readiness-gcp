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
        # Exception, labelled: the Firestore prices (official page, location of the default table
        # is a hypothesis) may only price the G-08 spike plan, never a campaign (doc 24 §6).
        for name, sc in self.result["scenarios"].items():
            for line in sc["lines"]:
                allowed = {"confirmed-official-page"}
                self.assertIn(line["price_status"], allowed, f"{name}: {line['name']}")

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


class BudgetAndFinOpsTests(unittest.TestCase):
    """Brief §8, Q-07, Q-08 (docs/06-cost-model.md)."""

    def setUp(self):
        self.model = json.loads((ROOT / "cost" / "cost-model.json").read_text())
        self.result = estimate.run(ROOT / "cost" / "cost-model.json", [])
        self.s = self.result["summary"]

    def test_budget_lines_sum_to_the_cumulative_limit(self):
        self.assertEqual(estimate.check_budget(self.model), [])
        self.assertEqual(sum(v["limit"] for v in self.model["budget"]["lines"].values()), 50.0)

    def test_inconsistent_budget_is_a_model_error(self):
        for mutate in (lambda b: b["lines"]["c1"].update(limit=6.0),
                       lambda b: b["lines"]["reserve"].update(authorized=True),
                       lambda b: b.update(cumulative_limit_usd=60.0)):
            model = json.loads(json.dumps(self.model))
            mutate(model["budget"])
            with self.subTest(), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp) / "m.json"
                path.write_text(json.dumps(model))
                (Path(tmp) / model["prices_file"]).write_text((ROOT / "cost" / model["prices_file"]).read_text())
                with self.assertRaises(estimate.ModelError):
                    estimate.run(path, [])

    def test_c1_envelopes(self):
        env = self.s["c1_envelopes"]
        self.assertTrue(env["planned"]["within_target"])
        for name in ("rule1_failure", "forged_registry_cap_6h", "forged_registry_cap_5h",
                     "simultaneous_failures_cap_5h", "partial_provisioning_then_full_run"):
            self.assertTrue(env[name]["within_limit"], name)

    def test_the_6h_cap_does_not_cover_simultaneous_failures_for_c1(self):
        """Recorded finding (doc 06, Q-17): one missed watchdog run plus a forged registry and a
        deleted lease exceeds the C1 limit with the 6 h global cap, not with a 5 h C1 cap."""
        env = self.s["c1_envelopes"]
        self.assertFalse(env["simultaneous_failures_cap_6h"]["within_limit"])
        self.assertTrue(env["simultaneous_failures_cap_5h"]["within_limit"])

    def test_budget_alerts_alone_do_not_protect_c1(self):
        self.assertFalse(self.s["c1_envelopes"]["billing_delay_only_no_watchdog"]["within_limit"])

    def test_stress_beyond_contingency_is_reported_separately(self):
        st = self.s["c1_stress"]["c1_durations_doubled"]
        self.assertFalse(st["within_target"])
        self.assertTrue(st["within_limit"])

    def test_failure_hours_follow_from_their_derivation(self):
        self.assertEqual(estimate.check_derivations(self.model), [])
        model = json.loads(json.dumps(self.model))
        model["scenarios"]["c1_age_cap_path"]["params"]["extra_h"] = 1.0
        self.assertTrue(estimate.check_derivations(model))

    def test_age_cap_scenarios_match_the_watchdog_and_guardrails_defaults(self):
        sys.path.insert(0, str(ROOT / "lifecycle"))
        from pdr_lifecycle import watchdog

        self.assertEqual(self.model["scenarios"]["c1_age_cap_path"]["derivation"]["hard_max_age_h"],
                         watchdog.DEFAULT_HARD_MAX_AGE_H)
        self.assertEqual(self.model["scenarios"]["c1_age_cap_path"]["derivation"]["c1_window_h"],
                         self.model["scenarios"]["c1_smoke"]["params"]["window_h"])
        tf = (ROOT / "infra" / "terraform" / "roots" / "guardrails" / "main.tf").read_text()
        self.assertRegex(tf, r'variable "watchdog_hard_max_age_h" \{[^}]*default\s+=\s+6\b')

    def test_hour_versus_day_decomposition(self):
        """One hour with everything running is 1.08; one day is 16.16, not 24 x 1.08, because the
        pipeline runs 2 of the 24 hours while databases and the API run all 24."""
        h = self.s["hour_vs_day"]
        self.assertAlmostEqual(self.result["scenarios"]["one_hour_running"]["total"], 1.08, places=2)
        self.assertAlmostEqual(self.result["scenarios"]["one_day_1x"]["total"], 16.16, places=2)
        self.assertAlmostEqual(h["day_subtotal_rebuilt"], h["day_subtotal"], places=2)
        self.assertAlmostEqual(h["always_on_per_hour"] + h["pipeline_share_per_hour"], h["one_hour_subtotal"], places=3)
        self.assertGreater(h["naive_24x_hour_total"], self.result["scenarios"]["one_day_1x"]["total"])

    def test_breakdowns_add_up(self):
        for name, sc in self.result["scenarios"].items():
            with self.subTest(scenario=name):
                self.assertAlmostEqual(sum(sc["by_category"].values()), sc["subtotal"], places=3)
                self.assertAlmostEqual(sum(sc["by_class"].values()), sc["subtotal"], places=3)

    def test_required_scenarios_exist_with_their_classes(self):
        classes = {n: set(sc["by_class"]) for n, sc in self.result["scenarios"].items()}
        self.assertEqual(classes["bootstrap_month"], {"permanent"})
        self.assertEqual(classes["idle_day_1x"], {"idle"})
        self.assertEqual(classes["forgotten_30d"], {"forgotten"})
        self.assertIn("residual", classes["c1_failure_overrun"])
        self.assertEqual(classes["residual_soft_delete_7d"], {"residual"})
        for name in ("one_hour_running", "one_day_1x", "month_30d_1x", "duty_cycle_30d_4h", "billing_delay_24h"):
            self.assertIn(name, classes)

    def test_unknown_class_is_rejected(self):
        sc = {"title": "t", "params": {"h": 1}, "lines": [{"name": "x", "category": "c", "class": "free-tier",
                                                         "price": "run_vcpu_second", "qty": "h"}]}
        prices = json.loads((ROOT / "cost" / "prices.us-central1.json").read_text())["prices"]
        with self.assertRaises(estimate.ModelError):
            estimate.price_scenario("x", sc, prices, 0.3)

    def test_control_plane_coverage_of_its_line(self):
        self.assertGreater(self.s["control_plane_months_in_line"], 1.0)

    def test_credits_fields_are_declared(self):
        self.assertEqual(self.result["credits_reporting"]["fields"],
                         ["gross_cost", "credit_eligible_cost", "credits_consumed", "net_cost", "projection_without_credits"])


class CapStudyTests(unittest.TestCase):
    """Third brief §2: C1 caps 4, 4.5, 5 and 6 h."""

    def setUp(self):
        self.cs = estimate.run(ROOT / "cost" / "cost-model.json", [])["summary"]["c1_cap_study"]

    def test_all_four_caps_with_ordered_deadlines(self):
        self.assertEqual(sorted(self.cs, key=float), ["4", "4.5", "5", "6"])
        for cap, c in self.cs.items():
            for d in (c["deadlines_single_failure"], c["deadlines_simultaneous_failures"]):
                with self.subTest(cap=cap):
                    self.assertLess(d["T1_stop_new_activities_h"], float(cap))
                    self.assertLess(float(cap), d["T2_cleanup_start_h"])
                    self.assertLess(d["T2_cleanup_start_h"], d["T3_cleanup_done_h"])
                    self.assertLess(d["T3_cleanup_done_h"], d["T5_costs_cease_h"])
                    self.assertLess(d["T5_costs_cease_h"], d["T4_absence_verified_h"])

    def test_cost_grows_with_the_cap_and_the_findings_hold(self):
        totals = [self.cs[k]["simultaneous_failures_total"] for k in ("4", "4.5", "5", "6")]
        self.assertEqual(totals, sorted(totals))
        self.assertFalse(self.cs["6"]["simultaneous_within_limit"])
        self.assertTrue(self.cs["5"]["simultaneous_within_limit"])
        self.assertLess(self.cs["5"]["simultaneous_margin_to_limit"], 0.10, "5 h leaves almost no margin")
        self.assertTrue(self.cs["4.5"]["planned_window_fits"])
        self.assertFalse(self.cs["4.5"]["stress_window_fits"])


class LedgerTests(unittest.TestCase):
    def setUp(self):
        self.ledger = json.loads((ROOT / "cost" / "ledger.json").read_text())
        self.model = json.loads((ROOT / "cost" / "cost-model.json").read_text())

    def test_lines_match_the_budget(self):
        self.assertEqual(set(self.ledger["spent_by_line"]), set(self.model["budget"]["lines"]))
        self.assertEqual(self.ledger["cumulative_limit_usd"], self.model["budget"]["cumulative_limit_usd"])

    def test_entries_sum_to_the_lines_and_respect_limits(self):
        sums = {k: 0.0 for k in self.ledger["spent_by_line"]}
        for e in self.ledger["entries"]:
            self.assertIn(e["label"], ("measured", "pending"))
            if e["label"] == "measured":
                sums[e["line"]] += e["gross_cost"]
            else:  # pending reconciliation: never counted as spent, never shown as zero
                self.assertIsNone(e["gross_cost"])
                self.assertTrue(e["pending_reconciliation"])
        for line, spent in self.ledger["spent_by_line"].items():
            self.assertAlmostEqual(sums[line], spent, places=2)
            self.assertLessEqual(spent, self.model["budget"]["lines"][line]["limit"])
        self.assertEqual(self.ledger["spent_by_line"]["reserve"], 0.0)

    def test_no_measured_spend_yet_and_envelopes_fit_their_line(self):
        """A-08: the G-08 spike ran; its cost is pending reconciliation (billing delay), so nothing
        is recorded as spent yet and the authorized envelope fits the spikes line."""
        self.assertEqual([e for e in self.ledger["entries"] if e["label"] == "measured"], [])
        self.assertEqual(sum(self.ledger["spent_by_line"].values()), 0.0)
        for e in self.ledger["entries"]:
            self.assertLessEqual(e["authorized_usd"], self.model["budget"]["lines"][e["line"]]["limit"]
                                 - self.ledger["spent_by_line"][e["line"]])
        self.assertEqual(set(self.ledger["credits"]), set(self.model["credits_reporting"]["fields"]))


if __name__ == "__main__":
    unittest.main()
