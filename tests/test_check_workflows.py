"""tools/checks/check_workflows.py: each rule fires on a mutation of the real files; the repository
passes. Skipped when PyYAML is absent (CI installs it from tools/requirements-dev.txt)."""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

try:
    import yaml  # noqa: F401
    from tools.checks import check_workflows as cw
except ImportError:  # pragma: no cover
    cw = None

CI = ROOT / ".github" / "workflows" / "ci.yml"
TPL = ROOT / "infra" / "github" / "workflow-templates"


@unittest.skipIf(cw is None, "PyYAML not installed")
class WorkflowPolicyTest(unittest.TestCase):
    def active(self, text: str) -> list[str]:
        return cw.check_active("ci.yml", text, cw.yaml.safe_load(text))

    def template(self, name: str, text: str) -> list[str]:
        return cw.check_template(name, name, text, cw.yaml.safe_load(text), cw.allowed_pairs())

    def assertRule(self, findings: list[str], rule: str):
        self.assertTrue(any(f" {rule} " in f for f in findings), findings)

    def test_repository_passes(self):
        self.assertEqual(cw.main(), 0)

    def test_active_workflow_mutations(self):
        ci = CI.read_text()
        cases = {
            "W1": ci.replace("permissions:\n  contents: read", "permissions:\n  contents: read\n  id-token: write", 1),
            "W1 auth": ci.replace("      - name: Dependencies (hash-locked)",
                                  "      - uses: google-github-actions/auth@" + "a" * 40 + "\n      - name: Dependencies (hash-locked)", 1),
            "W1 apply": ci.replace("run: tools/terraform/check.sh --mutations", "run: terraform apply -auto-approve"),
            "W2": ci.replace("permissions:\n  contents: read", "permissions: write-all", 1),
            "W3": ci.replace("  pull_request:\n", "  pull_request_target:\n", 1),
            "W4": ci.replace("  pull_request:\n", "  pull_request:\n  schedule:\n    - cron: '0 3 * * *'\n", 1),
            "W4 only": ci.replace("on:\n  push:\n    branches: [main, \"v*-offline\"]\n  pull_request:\n",
                                  "on:\n  schedule:\n    - cron: '*/5 * * * *'\n", 1),
            "W3 secrets": ci.replace("python-version: \"3.13\"", "python-version: ${{ secrets.X }}", 1),
            "P1": ci.replace("@3d3c42e5aac5ba805825da76410c181273ba90b1", "@v7", 1),
            "P2": ci.replace("    timeout-minutes: 15\n", "", 1),
        }
        for rule, text in cases.items():
            with self.subTest(rule=rule):
                self.assertNotEqual(text, ci, "mutation did not apply")
                self.assertRule(self.active(text), rule.split()[0])

    def test_template_mutations(self):
        c = (TPL / "campaign.yml").read_text()
        cases = {
            "T1": ("campaign.yml", c.replace("on:\n  workflow_dispatch:", "on:\n  push:\n    branches: [main]\n  workflow_dispatch:", 1)),
            "T1 schedule": ("campaign.yml", c.replace("on:\n  workflow_dispatch:", "on:\n  schedule:\n    - cron: '0 * * * *'\n  workflow_dispatch:", 1)),
            "T2 top": ("campaign.yml", c.replace("permissions: {}", "permissions:\n  id-token: write", 1)),
            "T2 env": ("campaign.yml", c.replace("environment: gcp-campaign-run", "environment: gcp-publish", 1)),
            "T2 no env": ("campaign.yml", c.replace("    environment: gcp-campaign\n", "", 1)),
            "T2 wrong file": ("publish.yml", (TPL / "publish.yml").read_text().replace("gcp-publish", "gcp-campaign")),
            "T3": ("campaign.yml", c.replace("if: github.ref == 'refs/heads/main'\n    runs-on: ubuntu-24.04\n    timeout-minutes: 45",
                                             "runs-on: ubuntu-24.04\n    timeout-minutes: 45", 1)),
            "T4 key": ("campaign.yml", c.replace("          service_account: ${{ vars.PDR_SA_DEPLOY }}",
                                                 "          service_account: ${{ vars.PDR_SA_DEPLOY }}\n          credentials_json: x", 1)),
            "T4 literal": ("campaign.yml", c.replace("${{ vars.PDR_WIF_PROVIDER }}",
                                                     "projects/0000000/locations/global/workloadIdentityPools/p/providers/g", 1)),
            "T5": ("campaign.yml", c.replace("  cancel-in-progress: false", "  cancel-in-progress: true", 1)),
            "P1": ("campaign.yml", c.replace("@7c6bc770dae815cd3e89ee6cdf493a5fab2cc093", "@v3", 1)),
        }
        for rule, (name, text) in cases.items():
            with self.subTest(rule=rule):
                self.assertRule(self.template(name, text), rule.split()[0])

    def test_templates_are_bound_to_the_wif_environments(self):
        pairs = cw.allowed_pairs()
        self.assertIn(("gcp-campaign-cleanup", "cleanup.yml"), pairs)
        self.assertNotIn(("gcp-campaign", "cleanup.yml"), pairs)
        for p in TPL.glob("*.yml"):
            doc = cw.yaml.safe_load(p.read_text())
            for jid, job in doc["jobs"].items():
                if (job.get("permissions") or {}).get("id-token") == "write":
                    self.assertIn((job["environment"], p.name), pairs, f"{p.name}:{jid}")

    def test_yaml_on_key_is_read(self):
        self.assertEqual(set(cw.triggers(cw.yaml.safe_load("on: [push]\njobs: {}"))), {"push"})
        self.assertEqual(set(cw.triggers(cw.yaml.safe_load("on: workflow_dispatch\njobs: {}"))), {"workflow_dispatch"})


if __name__ == "__main__":
    unittest.main()
