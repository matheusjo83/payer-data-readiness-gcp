"""EEF core (ADR 0015): schema validator, contract rules, value objects, checkpoints runner,
manifest, finance mapping, charts, diagrams, reports, engineering-process extension."""

from __future__ import annotations

import copy
import hashlib
import json
import sys
import tempfile
import threading
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eef.core import charts, contract, diagram, finance, manifest, report  # noqa: E402
from eef.core.checkpoints import CHECKPOINTS, Clock, Collector, Runner  # noqa: E402
from eef.core.schema import Schema  # noqa: E402
from eef.core.status import STATUSES, V, pending  # noqa: E402

SYN = ROOT / "eef" / "fixtures" / "synthetic"


def full():
    return json.loads((SYN / "valid" / "full.json").read_text())


class SchemaValidator(unittest.TestCase):
    def test_types_required_enum_pattern_minimum_ref(self):
        s = Schema({"$defs": {"n": {"type": "integer", "minimum": 0}}, "type": "object", "required": ["a"],
                    "additionalProperties": False,
                    "properties": {"a": {"$ref": "#/$defs/n"}, "b": {"enum": ["x"]}, "c": {"type": "string", "pattern": "^z"},
                                   "d": {"type": "array", "items": {"type": ["string", "null"]}, "minItems": 1}}})
        self.assertEqual(s.errors({"a": 1, "b": "x", "c": "zz", "d": [None, "q"]}), [])
        errs = s.errors({"a": -1, "b": "y", "c": "a", "d": [], "e": 1})
        self.assertEqual(len(errs), 5, errs)
        self.assertTrue(s.errors({}))  # missing a
        self.assertTrue(s.errors({"a": True}))  # bool is not an integer

    def test_unsupported_keyword_refused(self):
        with self.assertRaises(ValueError):
            Schema({"type": "object", "oneOf": []})

    def test_contract_schema_uses_only_supported_keywords(self):
        contract.schema()  # raises if not

    def test_contract_core_has_no_provider_specific_vocabulary(self):
        text = (ROOT / "eef" / "contracts" / "cec-v1.schema.json").read_text().lower()
        core = json.loads(text)
        core.get("properties", {}).pop("platform", None)
        blob = json.dumps(core)
        for word in ("cloud sql", "cloudsql", "gcs", "firestore", "bigquery", "cloud run", "s3", "dynamodb", "rds", "lambda",
                     "cosmos", "blob storage", "\"aurora", "iam.gserviceaccount"):
            self.assertNotIn(word, blob, word)


class ContractRules(unittest.TestCase):
    def test_valid_fixtures(self):
        for f in sorted((SYN / "valid").glob("*.json")):
            self.assertEqual(contract.load_and_validate(f), [], f.name)

    def test_every_invalid_fixture_fails_for_its_reason(self):
        exp = json.loads((SYN / "invalid" / "expectations.json").read_text())
        self.assertGreaterEqual(len(exp), 15)
        for e in exp:
            errs = contract.load_and_validate(SYN / "invalid" / e["file"])
            self.assertTrue(any(e["expect"] in x for x in errs), (e["file"], errs))

    def test_missing_value_is_never_zero(self):
        d = full()
        d["metrics"][1]["summary"] = {"value": 0, "status": "not_collected"}
        self.assertTrue(any("never zero" in e for e in contract.validate(d)))

    def test_extension_namespaces_are_open(self):
        d = full()
        d["platform"]["aws"] = {"anything": {"nested": [1, 2]}}
        d["platform"]["azure"] = {"x": 1}
        d["extensions"]["org.example.thing"] = {"v": 1}
        self.assertEqual(contract.validate(d), [])

    def test_utc_only(self):
        d = full()
        d["experiment"]["window"]["start"] = "2026-01-01T00:00:00+02:00"
        self.assertTrue(contract.validate(d))

    def test_window_order(self):
        d = full()
        d["experiment"]["window"]["end"] = "2025-01-01T00:00:00Z"
        self.assertIn("$.experiment.window: end before start", contract.validate(d))

    def test_reconciled_with_validated_billing_passes(self):
        d = full()
        d["costs"]["entries"][2]["value"] = V(0.03, "validated_authenticated", unit="USD", evidence="billing report")
        d["costs"]["entries"][2]["source"] = "billing report"
        d["costs"]["reconciliation"]["status"] = "validated_authenticated"
        self.assertEqual(contract.validate(d), [])


class ValueObjects(unittest.TestCase):
    def test_vocabulary(self):
        self.assertEqual(len(STATUSES), 11)
        schema_statuses = contract.schema().root["$defs"]["status"]["enum"]
        self.assertEqual(sorted(schema_statuses), sorted(STATUSES))

    def test_refusals(self):
        with self.assertRaises(ValueError):
            V(None, "observed")
        with self.assertRaises(ValueError):
            V(0, "pending")
        with self.assertRaises(ValueError):
            V(1, "measured")
        self.assertEqual(pending("x")["value"], None)


class FakeClock(Clock):
    def __init__(self):
        self.t = 0.0
        super().__init__(monotonic=lambda: self.t, sleep=self._sleep)

    def _sleep(self, s):
        self.t += s


class CheckpointRunner(unittest.TestCase):
    def test_thirteen_checkpoints_match_schema(self):
        self.assertEqual(len(CHECKPOINTS), 13)
        self.assertEqual(list(CHECKPOINTS), contract.schema().root["$defs"]["checkpoint"]["properties"]["name"]["enum"])

    def test_success_failure_partial(self):
        r = Runner(3600, 600, FakeClock())
        ok = Collector("ok", lambda c: {"n": 1})
        bad = Collector("bad", lambda c: 1 / 0, max_attempts=3, backoff_s=1)
        self.assertEqual(r.run("preflight", [ok])["status"], "observed")
        rec = r.run("post_provision_inventory", [ok, bad])
        self.assertEqual(rec["status"], "partial")
        self.assertEqual(rec["attempts"], 4)  # 1 ok + 3 bounded retries
        self.assertEqual(len(rec["errors"]), 3)
        self.assertTrue(rec["limitations"])
        self.assertEqual(r.run("effective_configuration", [bad])["status"], "failed")

    def test_timeout_abandons_collector(self):
        gate = threading.Event()
        r = Runner(3600, 10)
        slow = Collector("slow", lambda c: gate.wait(5) or {}, timeout_s=0.2, max_attempts=1)
        rec = r.run("execution_sampling", [slow])
        gate.set()
        self.assertEqual(rec["status"], "failed")
        self.assertIn("timeout", rec["errors"][0])

    def test_cleanup_reserve_stops_collection(self):
        clk = FakeClock()
        r = Runner(1000, 300, clk)
        clk.t = 750
        calls = []
        rec = r.run("functional_tests", [Collector("c", lambda c: calls.append(1) or {})])
        self.assertEqual(rec["status"], "not_collected")
        self.assertEqual(calls, [])
        self.assertIn("cleanup reserve", rec["limitations"][0])

    def test_retries_never_eat_the_reserve(self):
        clk = FakeClock()
        r = Runner(1000, 300, clk)
        clk.t = 690

        def fail(c):
            clk.t += 4
            raise RuntimeError("x")
        r.run("post_cleanup_audit", [Collector("f", fail, max_attempts=50, backoff_s=10)])
        self.assertLessEqual(clk.t, 700 + 4)

    def test_cleanup_always_runs_even_after_collection_failure(self):
        clk = FakeClock()
        r = Runner(1000, 300, clk)
        clk.t = 999
        ran = []
        rec = r.run_cleanup(lambda: ran.append(1) or {"verified": True}, export=[Collector("e", lambda c: 1 / 0)])
        self.assertEqual(ran, [1])
        self.assertEqual(rec["status"], "observed")
        self.assertEqual(r.records[0]["status"], "not_collected")

    def test_cleanup_failure_recorded(self):
        r = Runner(1000, 300, FakeClock())
        rec = r.run_cleanup(lambda: (_ for _ in ()).throw(RuntimeError("boom")))
        self.assertEqual(rec["status"], "failed")
        self.assertIn("boom", rec["errors"][0])
        self.assertEqual(r.run_cleanup(lambda: {})["status"], "partial")

    def test_records_fit_the_contract(self):
        r = Runner(1000, 100, FakeClock())
        r.run("preflight", [Collector("ok", lambda c: {})])
        r.run("lease_acquisition", [Collector("bad", lambda c: 1 / 0, max_attempts=1)])
        r.run_cleanup(lambda: {"verified": True})
        d = full()
        d["lifecycle"]["checkpoints"] = r.contract_checkpoints()
        self.assertEqual(contract.validate(d), [])


class Manifests(unittest.TestCase):
    def test_roles_digest_determinism_verify(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            (root / "orig.json").write_text('{"a": 1}\n')
            (root / "out.csv").write_text("a,b\n1,2\n")
            m = manifest.Manifest(root, {"name": "t", "version": "1"}, "abc1234", "pdr.cec/1.0")
            m.add(root / "orig.json", "original", "copied unchanged")
            with self.assertRaises(ValueError):
                m.add(root / "out.csv", "derived", "x")
            m.add(root / "out.csv", "derived", "table", derived_from=["orig.json"])
            a = m.write(root / "MANIFEST.json", generated_at="2026-01-01T00:00:00Z")
            b = m.document(generated_at="2027-01-01T00:00:00Z")
            self.assertEqual(a["content_sha256"], b["content_sha256"])
            self.assertIn("not", a["integrity_note"])
            self.assertEqual(manifest.verify(root / "MANIFEST.json"), [])
            (root / "out.csv").write_text("a,b\n1,3\n")
            self.assertIn("digest mismatch: out.csv", manifest.verify(root / "MANIFEST.json"))

    def test_unsanitized_entry_is_flagged(self):
        with tempfile.TemporaryDirectory() as t:
            root = Path(t)
            (root / "x.md").write_text("contact: someone@" + "corp-mail.io\n")
            m = manifest.Manifest(root, {"name": "t", "version": "1"}, None, "pdr.cec/1.0")
            e = m.add(root / "x.md", "original", "none")
            self.assertEqual(e["sanitization"]["status"], "findings")
            m.write(root / "M.json", "2026-01-01T00:00:00Z")
            self.assertTrue(any("sanitization" in x for x in manifest.verify(root / "M.json")))


class Finance(unittest.TestCase):
    LEDGER = {"id": "S-X", "authorized_usd": 0.5, "estimated_usd": {"nominal": "0.0396 (nominal)", "label": "estimate"},
              "gross_cost": None, "credits_consumed": None, "discounts": None, "net_cost": None, "label": "pending",
              "pending_reconciliation": True,
              "reconciliation_readings": [{"queried_at": "2026-12-12", "currency": "BRL", "gross": 0.0, "complete": False,
                                           "source": "owner reading of the billing report", "observed": "R$ 0,00",
                                           "period": {"from": "2026-12-10", "to": "2026-12-12"}}],
              "provisional_reconciliation": {"decision": "provisional; definitive pending", "next": "after 2026-12-15T23:13Z"}}

    def test_pending_ledger_never_becomes_zero(self):
        c = finance.from_ledger_entry(self.LEDGER)
        kinds = {e["kind"]: e for e in c["entries"] if e["kind"] in ("billed_gross", "net")}
        self.assertIsNone(kinds["billed_gross"]["value"]["value"])
        self.assertEqual(kinds["net"]["value"]["status"], "pending")
        prov = [e for e in c["entries"] if e["kind"] == "provisional_observation"]
        self.assertEqual(prov[0]["value"]["value"], 0.0)
        self.assertIn("not a definitive cost", prov[0]["value"]["note"])
        self.assertEqual(c["reconciliation"]["status"], "pending")
        d = full()
        d["costs"] = c
        self.assertEqual(contract.validate(d), [])

    def test_measured_ledger_is_validated(self):
        e = dict(self.LEDGER, label="measured", pending_reconciliation=False, gross_cost=0.03, net_cost=0.03, credits_consumed=0,
                 discounts=0, source="billing report 2026-12-20", reconciliation_readings=[])
        c = finance.from_ledger_entry(e)
        net = [x for x in c["entries"] if x["kind"] == "net"][0]
        self.assertEqual(net["value"]["status"], "validated_authenticated")
        d = full()
        d["costs"] = c
        self.assertEqual(contract.validate(d), [])

    def test_manual_csv_import(self):
        text = "service,gross,credits,discounts,net,currency,period_from,period_to\nDatabase,0.12,,,0.12,USD,2026-12-01,2026-12-31\n"
        rows = finance.import_billing_csv(text, "billing report export by hand", complete=False)
        self.assertEqual([r["kind"] for r in rows], ["provisional_observation", "credits", "discounts", "net"])
        self.assertIsNone(rows[1]["value"]["value"])
        full_rows = finance.import_billing_csv(text, "billing report", complete=True)
        self.assertEqual(full_rows[0]["value"]["status"], "validated_authenticated")
        with self.assertRaises(ValueError):
            finance.import_billing_csv("service,gross\nx,1\n", "s", True)


class ChartsDiagramsReports(unittest.TestCase):
    def test_no_chart_without_data_and_missing_is_not_zero(self):
        cap = charts.Caption("t", "s", "src", "p")
        self.assertIsNone(charts.bar_chart([], cap))
        self.assertIsNone(charts.line_chart([(0, 1)], cap))
        svg = charts.bar_chart([("a", 2.0, "observed"), ("b", None, "pending")], cap)
        self.assertIn("stroke-dasharray", svg)
        self.assertIn(">pending<", svg)
        for k in ("Unit: s", "Source: src", "Period: p"):
            self.assertIn(k, svg)

    def test_diagram_draws_only_evidence(self):
        d = full()
        self.assertIsNone(diagram.render(d, "planned"))  # no evidence for the planned variant
        svg = diagram.render(d, "provisioned")
        self.assertIn("res-db", svg)
        self.assertIn("connects", svg)
        after = diagram.render(d, "after_cleanup")
        self.assertNotIn("res-db", after)
        self.assertIn("no campaign resource observed", after)
        d["relations"] = []
        self.assertNotIn("marker-end", diagram.render(d, "provisioned"))

    def test_report_sections_unavailable_and_determinism(self):
        d = full()
        with tempfile.TemporaryDirectory() as a, tempfile.TemporaryDirectory() as b:
            fa = report.generate(d, Path(a))
            fb = report.generate(copy.deepcopy(d), Path(b))
            self.assertEqual([hashlib.sha256(x.read_bytes()).hexdigest() for x in fa],
                             [hashlib.sha256(x.read_bytes()).hexdigest() for x in fb])
            html = (Path(a) / "report.html").read_text()
            for i, s in enumerate(report.SECTIONS, 1):
                self.assertTrue(f"{i}. {s}" in html, s)
            self.assertTrue("unavailable (not collected" in html)
            self.assertFalse("<script" in html.lower())
            names = {x.name for x in fa}
            self.assertNotIn("chart-metric-cpu-utilization.svg", names)  # metric not collected: no chart

    def test_retrospective_banner(self):
        d = full()
        d["experiment"]["collection_mode"] = "retrospective"
        d["limitations"].append("retrospective: built from preserved evidence")
        with tempfile.TemporaryDirectory() as t:
            report.generate(d, Path(t))
            self.assertIn("This report is retrospective", (Path(t) / "report.md").read_text())


class EngineeringProcess(unittest.TestCase):
    def test_times_not_collected_and_limits_stated(self):
        from eef.core import devprocess
        facts = {"commits": 3, "agent_coauthored_commits": 2, "lines_added": 10, "lines_removed": 1,
                 "first_commit_at": None, "last_commit_at": None}
        ext = devprocess.extension(facts, "a..b", [{"kind": "decision"}, {"kind": "authorization"}])
        self.assertEqual(ext["human_time"]["status"], "not_collected")
        self.assertIsNone(ext["agent_time"]["value"])
        self.assertEqual(ext["decisions"]["value"], 1)
        self.assertEqual(ext["regressions"]["status"], "not_collected")
        self.assertTrue(any("not productivity" in x for x in ext["attribution_limits"]))
        d = full()
        d["extensions"]["engineering_process"] = ext
        self.assertEqual(contract.validate(d), [])


if __name__ == "__main__":
    unittest.main()
