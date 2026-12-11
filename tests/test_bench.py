"""tools/bench/c1_local.py: the parts that decide what the benchmark reports and what it may touch
(the benchmark itself needs Docker and the upstream checkout; its evidence is in doc 06)."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools" / "bench"))
import c1_local as B  # noqa: E402


class BenchTest(unittest.TestCase):
    def test_summary_is_median_and_maximum_of_successful_runs_only(self):
        ok = lambda t, x: {"ok": True, "total_s": t, "phases": {n: x for n, _ in B.PHASES}}  # noqa: E731
        runs = [ok(10, 1.0), ok(30, 3.0), ok(20, 2.0), {"ok": False, "total_s": 99, "phases": {}}]
        s = B.summarize(runs)
        self.assertEqual(s["total"], {"runs_s": [10, 30, 20], "median_s": 20, "max_s": 30})
        self.assertNotIn("p95", str(s))

    def test_every_container_is_renamed_and_built_images_retagged(self):
        with tempfile.TemporaryDirectory() as d:
            text = B.override_file(Path(d)).read_text()
        for s in B.SERVICES:
            self.assertIn(f"container_name: {B.PROJECT}-{s}", text)
        self.assertNotIn("image: payer-", text)
        self.assertEqual(text.count("image: pdrbench/"), len(B.BUILT))

    def test_the_shim_maps_only_upstreams_hard_coded_gateway(self):
        self.assertEqual(B.SHIM_MAP, {"payer-fhir-gateway": "pdrbench-fhir-gateway"})

    def test_pipeline_steps_go_through_pdr_step(self):
        pdr = [c[1] for _, cmds in B.PHASES if isinstance(cmds, list) for c in cmds if c[0] == "pdr"]
        self.assertEqual(pdr, ["seed", "pbm", "synthea", "ingest", "dbt", "cdc-reconcile", "fhir-publish",
                               "api-check", "provider-api-check"])


if __name__ == "__main__":
    unittest.main()
