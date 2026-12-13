"""EEF GCP provider (ADR 0015): catalogue, offline collectors, pattern pack alignment, style,
retrospective documents for G-08, S-01 and S-02 built from preserved evidence."""

from __future__ import annotations

import ast
import hashlib
import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eef.core import assemble, contract  # noqa: E402
from eef.core.checkpoints import CHECKPOINTS, Runner  # noqa: E402
from eef.core.sanitize import Sanitizer  # noqa: E402
from eef.core.status import V  # noqa: E402
from eef.providers.gcp import catalog, patterns, retro, style  # noqa: E402
from eef.providers.gcp.collectors import (GcpCollector, LiveCollectionNotAuthorized, all_collectors,  # noqa: E402
                                          outcome_of)

EVID = ROOT / "docs" / "evidence"


def load_cli():
    import importlib.util
    spec = importlib.util.spec_from_file_location("eef_cli", ROOT / "tools" / "eef" / "eef.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Catalogue(unittest.TestCase):
    def test_seventeen_collectors_fully_documented(self):
        self.assertEqual(len(catalog.COLLECTORS), 17)
        ids = {c["id"] for c in catalog.COLLECTORS}
        self.assertEqual(ids, {"asset_inventory", "resource_manager", "cloud_sql", "gcs", "firestore", "cloud_run", "workflows",
                               "artifact_registry", "compute", "monitoring", "logging_audit", "iam", "billing", "terraform",
                               "github_actions", "app_tests", "security_scanners"})
        for c in catalog.COLLECTORS:
            for f in catalog.FIELDS:
                self.assertTrue(c.get(f), (c["id"], f))
            self.assertTrue(set(c["checkpoints"]) <= set(CHECKPOINTS), c["id"])
            self.assertTrue((ROOT / "eef" / "fixtures" / "gcp" / c["fixture"]).is_file(), c["id"])

    def test_costs_are_labelled_and_nothing_is_free(self):
        for c in catalog.COLLECTORS:
            self.assertTrue(c["cost"].startswith(("[P]", "[E]", "none")), c["id"])
            self.assertNotIn("free", c["cost"].lower(), c["id"])

    def test_permissions_are_read_only(self):
        for c in catalog.COLLECTORS:
            for p in c["permissions"]:
                for verb in (".create", ".delete", ".update", ".setIamPolicy", ".actAs", ".getAccessToken", "keys.create"):
                    self.assertNotIn(verb, p, (c["id"], p))

    def test_billing_needs_no_export_or_api(self):
        b = catalog.by_id()["billing"]
        self.assertIn("manual", b["title"].lower())
        self.assertIn("no BigQuery", b["limitations"])


class OfflineCollectors(unittest.TestCase):
    def test_live_mode_refused(self):
        for c in all_collectors():
            with self.assertRaises(LiveCollectionNotAuthorized):
                c.collect(mode="live")

    def test_no_network_or_cloud_client_imports(self):
        for f in (ROOT / "eef" / "providers" / "gcp").glob("*.py"):
            tree = ast.parse(f.read_text())
            mods = {n.module for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module} | {
                a.name for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
            for bad in ("google", "googleapiclient", "requests", "urllib.request", "http.client", "socket", "subprocess", "boto3"):
                self.assertFalse(any(m == bad or m.startswith(bad + ".") for m in mods), (f.name, bad))

    def test_all_fixtures_assemble_into_a_valid_document(self):
        base = json.loads((ROOT / "eef" / "fixtures" / "synthetic" / "valid" / "minimal.json").read_text())
        doc = assemble.skeleton(base["experiment"], {"name": "gcp", "region": V("us-central1", "simulated")}, base["application"])
        doc.update({k: base[k] for k in ("lifecycle", "cleanup", "provenance", "limitations")})
        doc["costs"] = {"original_currency": "USD", "entries": [], "reconciliation": {"status": "pending"}}
        for c in all_collectors():
            assemble.merge(doc, c.collect())
        doc["platform"]["gcp"]["schema"] = "pdr.cec.platform.gcp/1.0"
        self.assertEqual(contract.validate(doc), [])
        self.assertGreaterEqual(len(doc["resources"]), 8)
        self.assertTrue(all(r["phases"].get("provisioned", r["phases"].get("defined_in_iac"))["status"] == "simulated" for r in doc["resources"]))
        names = {m["name"] for m in doc["metrics"]}
        self.assertIn("wal.retained", names)
        self.assertIn("cloudsql.googleapis.com/database/cpu/utilization".split("/", 1)[1].replace("/", ".").replace("database.", "db."), names)

    def test_monitoring_converts_ratio_to_percent_and_keeps_interval(self):
        m = GcpCollector("monitoring").collect()["metrics"][0]
        self.assertEqual(m["unit"], "percent")
        self.assertEqual(m["interval_s"], 60)
        self.assertAlmostEqual(m["samples"][-1]["value"], 42.0)

    def test_billing_import_stays_provisional(self):
        e = GcpCollector("billing").collect()["cost_entries"]
        self.assertTrue(all(x["kind"] != "billed_gross" for x in e))
        self.assertTrue(any(x["value"]["value"] is None and x["value"]["status"] == "pending" for x in e))

    def test_terraform_is_defined_in_iac_only(self):
        res = GcpCollector("terraform").collect()["resources"]
        self.assertTrue(all(list(r["phases"]) == ["defined_in_iac"] for r in res))

    def test_iam_records_zero_keys_with_evidence(self):
        ctl = GcpCollector("iam").collect()["security"]["controls"][0]
        self.assertEqual((ctl["value"]["value"], ctl["value"].get("evidence")), (0, "key listing"))

    def test_runner_integration(self):
        r = Runner(600, 60)
        rec = r.run("post_provision_inventory", [GcpCollector("asset_inventory").as_runner_collector()])
        self.assertEqual(rec["status"], "simulated")

    def test_outcome_mapping_never_upgrades(self):
        self.assertEqual(outcome_of("failed"), ("failed", "failed"))
        self.assertEqual(outcome_of("not verifiable: deleted"), ("not_measured", "not_collected"))
        self.assertEqual(outcome_of("something new"), ("not_run", "not_collected"))


class PatternPack(unittest.TestCase):
    def test_aligned_with_repository_patterns(self):
        from tools.security.patterns import REPLACE
        for kind, key in patterns.ALIGNED.items():
            self.assertEqual(patterns.PACK[kind].pattern, REPLACE[key][0].pattern, kind)

    def test_gcp_identifiers_redacted(self):
        san = Sanitizer(packs=[patterns.PACK])
        sa = "runner@" + "pdr-syn-proj" + ".iam.gserviceaccount.com"
        number = "projects/" + "1234" + "56789012"
        token = "ya29." + "a" * 30
        billing = "-".join(["0A1B2C", "3D4E5F", "6A7B8C"])
        uid = "-".join(["1f2e3d4c", "aaaa", "bbbb", "cccc", "0123456789ab"])
        out = san.text(" ".join([sa, number, token, billing, uid]))
        for v in (sa, number[len("projects/"):], token, billing, uid):
            self.assertNotIn(v, out)
        self.assertEqual(san.findings(out), [])


class Style(unittest.TestCase):
    def test_icon_slots_cover_categories_and_icons_not_bundled(self):
        cats = contract.schema().root["$defs"]["resource"]["properties"]["category"]["enum"]
        self.assertTrue(set(style.STYLE["icons"]) <= set(cats))
        self.assertIn("not embedded", style.STYLE["icon_note"])
        self.assertFalse(list((ROOT / "eef").rglob("*.png")))


class Retrospective(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.hashes = {p: hashlib.sha256(p.read_bytes()).hexdigest() for d in ("v0.3.0/g08", "v0.3.0/s01", "v0.4.0/s02")
                      for p in (EVID / d).iterdir() if p.is_file()}
        cls.docs = {k: b() for k, b in retro.BUILDERS.items()}

    def test_originals_untouched(self):
        for p, h in self.hashes.items():
            self.assertEqual(hashlib.sha256(p.read_bytes()).hexdigest(), h, p)

    def test_documents_valid_retrospective_and_complete_checkpoints(self):
        for k, d in self.docs.items():
            self.assertEqual(contract.validate(d), [], k)
            self.assertEqual(d["experiment"]["collection_mode"], "retrospective")
            self.assertEqual(sorted(c["name"] for c in d["lifecycle"]["checkpoints"]), sorted(CHECKPOINTS), k)
            self.assertTrue(all(s["role"] in ("original", "derived") for s in d["provenance"]["sources"]))

    def test_provenance_hashes_match_originals(self):
        for d in self.docs.values():
            for s in d["provenance"]["sources"]:
                self.assertEqual(hashlib.sha256((ROOT / s["path"]).read_bytes()).hexdigest(), s["sha256"], s["path"])

    def test_s02_classification_preserved(self):
        t = {x["id"]: x for x in self.docs["s02"]["tests"]}
        self.assertEqual(t["C03"]["outcome"], "failed")
        self.assertEqual(t["C12"]["outcome"], "not_measured")
        self.assertEqual(t["C13"]["outcome"], "not_measured")
        self.assertIn("raw case status: passed", t["C12"]["finding"])
        counts = {}
        for x in t.values():
            counts[x["outcome"]] = counts.get(x["outcome"], 0) + 1
        self.assertEqual(counts, {"passed": 7, "observed": 3, "failed": 1, "not_measured": 2})

    def test_s02_monitoring_and_audit_unavailable(self):
        d = self.docs["s02"]
        cpu = [m for m in d["metrics"] if m["name"] == "db.cpu.utilization"][0]
        self.assertEqual((cpu["status"], cpu.get("samples")), ("not_collected", None))
        audit = [c for c in d["security"]["controls"] if c["key"] == "audit.events"][0]
        self.assertIsNone(audit["value"]["value"])

    def test_s02_wal_rate_is_scoped_and_extrapolation_is_hypothesis(self):
        m = {x["name"]: x for x in self.docs["s02"]["metrics"]}
        self.assertEqual(m["wal.retained_growth"]["summary"]["value"], 4.05)
        self.assertIn("not a property of Cloud SQL", m["wal.retained_growth"]["context"])
        self.assertEqual(m["wal.disk_fill_time"]["status"], "hypothesis")
        self.assertTrue(m["wal.disk_fill_time"]["extrapolation"])
        self.assertEqual(len(m["wal.retained"]["samples"]), 21)

    def test_costs_pending_never_zero(self):
        for k, d in self.docs.items():
            billed = [e for e in d["costs"]["entries"] if e["kind"] in ("billed_gross", "net", "credits", "discounts")]
            self.assertEqual(len(billed), 4, k)
            self.assertTrue(all(e["value"]["value"] is None and e["value"]["status"] == "pending" for e in billed), k)
            self.assertEqual(d["costs"]["reconciliation"]["status"], "pending")
        prov = [e for e in self.docs["g08"]["costs"]["entries"] if e["kind"] == "provisional_observation"]
        self.assertEqual(prov[0]["currency"], "BRL")
        self.assertEqual(prov[0]["fx"]["status"], "hypothesis")
        self.assertIn("not a definitive cost", prov[0]["value"]["note"])

    def test_s01_runs_not_consolidated(self):
        ids = {t["id"] for t in self.docs["s01"]["tests"]}
        self.assertIn("main-20", ids)
        self.assertIn("supplement-20", ids)
        main20 = [t for t in self.docs["s01"]["tests"] if t["id"] == "main-20"][0]
        self.assertEqual(main20["outcome"], "failed")

    def test_g08_latency_summaries(self):
        m = [x for x in self.docs["g08"]["metrics"] if x["name"] == "lease.gcs.conditional_write_latency" and x["aggregation"] == "p95"][0]
        self.assertEqual(m["summary"]["value"], 1300.0)

    # --- A-15 §6: correspondence with the original evidence and traceability -----------------
    def test_values_match_the_original_files(self):
        lat = json.loads((EVID / "v0.3.0" / "g08" / "cases-202715.json").read_text())["latency"]
        m = {(x["name"], x.get("aggregation")): x for x in self.docs["g08"]["metrics"]}
        for store, key in (("firestore", "lease.firestore.conditional_write_latency"), ("gcs", "lease.gcs.conditional_write_latency")):
            for agg in ("p50", "p95"):
                got = m[(key, agg)]
                self.assertEqual(got["summary"]["value"], lat[store][f"{agg}_ms"], (key, agg))   # same precision, no rounding
                self.assertEqual(got["unit"], "ms")
        c10 = [c for c in json.loads((EVID / "v0.4.0" / "s02" / "cases.json").read_text())["cases"] if c["id"] == "C10"][0]["observed"]
        wal = [x for x in self.docs["s02"]["metrics"] if x["name"] == "wal.retained"][0]
        self.assertEqual(wal["unit"], "bytes")
        self.assertEqual([(s["t"], s["value"]) for s in wal["samples"]], [(s["t_s"], s["retained_bytes"]) for s in c10["samples"]])
        growth = [x for x in self.docs["s02"]["metrics"] if x["name"] == "wal.retained_growth"][0]
        self.assertEqual(growth["summary"]["value"], c10["retained_growth_gib_per_h"])

    def test_every_value_has_a_source_and_timestamps_are_utc(self):
        for k, d in self.docs.items():
            for x in d["metrics"]:
                self.assertTrue(x.get("source"), (k, x["name"]))
            for c in d["lifecycle"]["checkpoints"]:
                self.assertTrue(c.get("source"), (k, c["name"]))
                for f in ("started_at", "ended_at"):
                    if c.get(f) is not None:
                        self.assertRegex(c[f], r"Z$", (k, c["name"], f))
            for t in d["tests"]:
                self.assertTrue(t.get("evidence"), (k, t["id"]))

    def test_observations_estimates_and_hypotheses_stay_separate(self):
        for k, d in self.docs.items():
            for x in d["metrics"]:
                if x.get("extrapolation"):
                    self.assertEqual(x["status"], "hypothesis", (k, x["name"]))
            for e in d["costs"]["entries"]:
                if e["kind"] == "estimate":
                    self.assertEqual(e["value"]["status"], "estimated", k)

    def test_negative_results_preserved(self):
        outcomes = {k: {t["outcome"] for t in d["tests"]} for k, d in self.docs.items()}
        self.assertIn("failed", outcomes["s01"])
        self.assertIn("failed", outcomes["s02"])

    def test_no_invented_severity(self):
        for k in ("s01", "s02"):
            for f in self.docs[k]["security"].get("findings", []):
                self.assertEqual(f.get("severity"), "unknown", (k, f))
            self.assertTrue(any("severities are unknown" in lim for lim in self.docs[k]["limitations"]), k)

    def test_never_presented_as_automatic_collection(self):
        out = ROOT / "docs" / "evidence" / "eef" / "retro"
        for k, d in self.docs.items():
            self.assertEqual(d["experiment"]["collection_mode"], "retrospective")
            if out.is_dir():
                md = (out / k / "report.md").read_text()
                self.assertIn("retrospective", md.lower())
                self.assertNotIn("collected automatically during", md.lower())

    def test_every_chart_and_table_is_traceable(self):
        out = ROOT / "docs" / "evidence" / "eef" / "retro"
        if not out.is_dir():
            self.skipTest("retrospective outputs not generated")
        for k in self.docs:
            man = json.loads((out / k / "MANIFEST.json").read_text())
            entries = {e["path"]: e for e in man["entries"]}
            for f in (out / k).iterdir():
                if f.name == "MANIFEST.json":
                    continue
                self.assertIn(f.name, entries, (k, f.name))
                e = entries[f.name]
                self.assertTrue(e.get("derived_from"), (k, f.name))
                self.assertTrue(e.get("transformation"), (k, f.name))
                self.assertEqual(e["sanitization"]["status"], "clean", (k, f.name))
                if f.suffix == ".svg":
                    svg = f.read_text()
                    self.assertIn("<title>", svg)
                    self.assertIn("Source", svg, (k, f.name))

    def test_committed_outputs_match_a_fresh_build(self):
        import os
        import tempfile
        cli = load_cli()
        out = ROOT / "docs" / "evidence" / "eef" / "retro"
        if not out.is_dir():
            self.skipTest("retrospective outputs not generated")
        man = json.loads((out / "s02" / "MANIFEST.json").read_text())
        epoch = str(int(__import__("datetime").datetime.fromisoformat(man["generated_at"].replace("Z", "+00:00")).timestamp()))
        with tempfile.TemporaryDirectory() as t:
            old = os.environ.get("SOURCE_DATE_EPOCH")
            os.environ["SOURCE_DATE_EPOCH"] = epoch
            try:
                self.assertEqual(cli.main(["retro", "all", "--out", t]), 0)
            finally:
                if old is None:
                    os.environ.pop("SOURCE_DATE_EPOCH", None)
                else:
                    os.environ["SOURCE_DATE_EPOCH"] = old
            for k in retro.BUILDERS:
                fresh = sorted(p.name for p in (Path(t) / k).iterdir())
                self.assertEqual(fresh, sorted(p.name for p in (out / k).iterdir()), k)
                for name in fresh:
                    self.assertEqual((Path(t) / k / name).read_bytes(), (out / k / name).read_bytes(), f"{k}/{name}")


if __name__ == "__main__":
    unittest.main()
