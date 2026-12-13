"""Reconciliation recording (A-11 §2): validation rules; synthetic figures, a copy of the ledger."""

import copy
import datetime as dt
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "cost"))
import reconcile as R  # noqa: E402

NOW = dt.datetime(2026, 12, 13, 0, 0, tzinfo=dt.UTC)


def reading(**kw):
    r = {"experiment": "S-01", "queried_at": "2026-12-12T22:50:00Z", "source": "Cloud Billing Reports (owner)",
         "period": {"from": "2026-12-11", "to": "2026-12-12"}, "currency": "BRL", "gross": 0.40, "credits": 0.0,
         "discounts": 0.0, "net": 0.40, "services": {"Cloud Storage": 0.05, "Cloud Run": 0.0, "Other": 0.35},
         "usd_per_brl": 0.18, "rate_source": "synthetic test rate", "rate_date": "2026-12-12",
         "project_state": "DELETE_REQUESTED", "residual": "none observed", "complete": True, "limitations": "test"}
    r.update(kw)
    return r


class Validate(unittest.TestCase):
    def test_valid(self):
        self.assertEqual(R.validate(reading(), NOW), [])

    def test_not_before_the_authorized_time(self):
        self.assertTrue(R.validate(reading(queried_at="2026-12-12T22:00:00Z"), NOW))
        self.assertTrue(R.validate(reading(experiment="G-08", queried_at="2026-12-12T20:00:00Z"), NOW))

    def test_arithmetic_services_currency_rate(self):
        self.assertTrue(R.validate(reading(net=0.30), NOW))
        self.assertTrue(R.validate(reading(services={"x": 0.1}), NOW))
        self.assertTrue(R.validate(reading(currency="USD"), NOW))
        self.assertTrue(R.validate(reading(rate_source=""), NOW))
        self.assertTrue(R.validate(reading(usd_per_brl=5.2), NOW))
        self.assertTrue(R.validate(reading(credits=-0.1, net=0.5), NOW))

    def test_zero_needs_evidence(self):
        z = reading(gross=0, net=0, services={"Cloud Storage": 0})
        self.assertTrue(R.validate(z, NOW))
        self.assertEqual(R.validate(dict(z, zero_evidence="report rows for the period all BRL 0.00, usage rows present"), NOW), [])


class Apply(unittest.TestCase):
    def setUp(self):
        self.ledger = json.loads((ROOT / "cost/ledger.json").read_text())

    def test_incomplete_stays_pending(self):
        led = copy.deepcopy(self.ledger)
        e = R.apply(led, reading(complete=False))
        self.assertEqual((e["label"], e["gross_cost"], e["pending_reconciliation"]), ("pending", None, True))
        self.assertEqual(sum(led["spent_by_line"].values()), 0.0)

    def test_provisional_reading_keeps_the_cost_pending(self):
        ledger = json.loads((ROOT / "cost/ledger.json").read_text())
        r = reading(gross=0.0, net=0.0, services={}, complete=False, observed="no charge identified",
                    provisional_decision="accepted for the S-02 financial gate only",
                    next_reconciliation="after 72 h and after the billing period closes", filters={"projects": 2})
        self.assertEqual(R.validate(r, NOW), [])
        e = R.apply(copy.deepcopy(ledger), r)
        self.assertEqual((e["label"], e["gross_cost"], e["pending_reconciliation"]), ("pending", None, True))
        self.assertEqual(e["provisional_reconciliation"]["decision"], "accepted for the S-02 financial gate only")
        self.assertEqual(e["reconciliation_readings"][-1]["filters"], {"projects": 2})

    def test_complete_is_measured_and_summed(self):
        led = copy.deepcopy(self.ledger)
        e = R.apply(led, reading())
        self.assertEqual(e["label"], "measured")
        self.assertAlmostEqual(e["gross_cost"], 0.072, places=4)
        self.assertAlmostEqual(led["spent_by_line"]["spikes_equivalence"], 0.072, places=4)
        self.assertEqual(led["spent_by_line"]["reserve"], 0.0)


if __name__ == "__main__":
    unittest.main()
