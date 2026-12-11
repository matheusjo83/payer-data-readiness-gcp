"""Terraform profiles and the cost model describe the same sizes (backlog 0.2-04): a profile that
grows without its cost scenario would make the estimate wrong silently. Parsed textually (the
profiles are small HCL literals); level S."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
PROFILES = ROOT / "infra" / "terraform" / "profiles"
MODEL = json.loads((ROOT / "cost" / "cost-model.json").read_text())


def cpu(v: str) -> float:
    return float(v)


def mem_gib(v: str) -> float:
    m = re.fullmatch(r"([0-9.]+)(Mi|Gi)", v)
    return float(m.group(1)) / (1024 if m.group(2) == "Mi" else 1)


def profile(name: str) -> str:
    return (PROFILES / name).read_text()


def db(text: str, which: str) -> dict:
    m = re.search(rf"{which}\s*=\s*\{{\s*vcpu\s*=\s*(\d+),\s*memory_mib\s*=\s*(\d+),\s*disk_gib\s*=\s*(\d+)", text)
    return {"vcpu": int(m.group(1)), "gib": int(m.group(2)) / 1024, "disk": int(m.group(3))}


def api_totals(text: str) -> tuple[float, float]:
    block = text[text.index("api = {"):]
    block = block[:block.index("\n}\n")]
    pairs = re.findall(r'cpu\s*=\s*"([0-9.]+)",\s*memory\s*=\s*"([0-9.]+(?:Mi|Gi))"', block)
    return sum(cpu(c) for c, _ in pairs), sum(mem_gib(m) for _, m in pairs)


def pipeline(text: str) -> tuple[float, float]:
    block = text[text.index("pipeline = {"):]
    return cpu(re.search(r'cpu\s*=\s*"([0-9.]+)"', block).group(1)), mem_gib(re.search(r'memory\s*=\s*"([^"]+)"', block).group(1))


class C1ProfileTest(unittest.TestCase):
    def setUp(self):
        self.text = profile("c1-smoke.tfvars")
        self.p = MODEL["scenarios"]["c1_smoke"]["params"]

    def test_databases_match(self):
        for which in ("legacy", "catalog"):
            d = db(self.text, f"{which}_db")
            self.assertEqual(d["vcpu"], self.p[f"{which}_vcpu"])
            self.assertAlmostEqual(d["gib"], self.p[f"{which}_gib"], places=2)
            self.assertEqual(d["disk"], self.p["sql_disk_gib"])

    def test_pipeline_matches(self):
        self.assertEqual(pipeline(self.text), (self.p["pipeline_vcpu"], self.p["pipeline_gib"]))

    def test_api_sidecars_sum_to_the_priced_instance(self):
        self.assertEqual(api_totals(self.text), (self.p["api_vcpu"], self.p["api_gib"]))

    def test_failure_scenarios_use_the_same_sizes(self):
        for name in ("c1_failure_overrun", "c1_age_cap_path", "billing_delay_24h", "forgotten_30d"):
            q = MODEL["scenarios"][name]["params"]
            for k in ("legacy_vcpu", "legacy_gib", "catalog_vcpu", "catalog_gib", "sql_disk_gib", "api_vcpu", "api_gib"):
                self.assertEqual(q[k], self.p[k], f"{name}.{k}")

    def test_no_control_vm_in_c1(self):
        self.assertIn("control_vm = { enabled = false", self.text)


class EveryProfileTest(unittest.TestCase):
    def test_no_identifiers_and_no_region_override(self):
        for path in PROFILES.glob("*.tfvars"):
            text = path.read_text()
            with self.subTest(profile=path.name):
                for forbidden in ("project_id", "region", "image", "service_account", "billing"):
                    self.assertNotRegex(text, rf"(?m)^\s*\w*{forbidden}\w*\s*=", forbidden)

    def test_api_stays_within_one_cloud_run_instance_limit(self):
        for path in PROFILES.glob("*.tfvars"):
            vcpu, gib = api_totals(path.read_text())
            with self.subTest(profile=path.name):
                self.assertLessEqual(vcpu, 8)  # Cloud Run: up to 8 vCPU per instance [D]
                self.assertLessEqual(gib, 32)  # and 32 GiB [D]


class GuardrailsProfileTest(unittest.TestCase):
    def test_c1_cap_profile_matches_the_c1_campaign_and_a06(self):
        text = (PROFILES / "guardrails" / "c1.tfvars").read_text()
        caps = dict(re.findall(r"(\w+)\s*=\s*([0-9.]+)", text.split("{", 1)[1].split("}", 1)[0]))
        campaign = re.search(r'(?m)^campaign\s*=\s*"([^"]+)"', profile("c1-smoke.tfvars")).group(1)
        self.assertEqual(list(caps), [campaign])
        self.assertLessEqual(float(caps[campaign]), 5.0, "A-06: C1 at most 5 h")
        self.assertNotIn("watchdog_hard_max_age_h", text, "the 6 h global default is not changed here")

    def test_candidate_4h30_is_separate_and_shorter(self):
        """A-07: 4.5 h is a candidate; the approved 5 h file stays as it is until confirmed."""
        approved = (PROFILES / "guardrails" / "c1.tfvars").read_text()
        cand = (PROFILES / "guardrails" / "c1-candidate-4h30.tfvars").read_text()
        self.assertRegex(approved, r"c1\s*=\s*5\b")
        self.assertRegex(cand, r"c1\s*=\s*4\.5\b")
        self.assertIn("CANDIDATE", cand)


if __name__ == "__main__":
    unittest.main()
