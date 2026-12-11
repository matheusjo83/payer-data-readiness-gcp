"""WIF provider condition: generation from the policy model and offline evaluation against
positive and negative GitHub claim sets (backlog 0.2-06). Level S; the real exchange is G-07."""

from __future__ import annotations

import json
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from tools.iam import model, wif  # noqa: E402

FIXTURE = ROOT / "tests" / "fixtures" / "wif_condition.json"
POLICY = model.load()
IDS = {"owner_id": "1000001", "repository_id": "2000002", "repository": "example-owner/payer-data-readiness-gcp"}
COND = wif.condition(POLICY, IDS["owner_id"], IDS["repository_id"], IDS["repository"])
WF = IDS["repository"] + "/.github/workflows/"


def claims(**over):
    base = {"repository_owner_id": IDS["owner_id"], "repository_id": IDS["repository_id"],
            "ref": "refs/heads/main", "environment": "gcp-campaign",
            "job_workflow_ref": WF + "campaign.yml@refs/heads/main",
            "sub": "repo:" + IDS["repository"] + ":environment:gcp-campaign"}
    base.update(over)
    return {k: v for k, v in base.items() if v is not None}


class ConditionTest(unittest.TestCase):
    def test_fixture_matches_generator(self):
        """The Terraform module's test compares its rendering with the same fixture."""
        fixture = json.loads(FIXTURE.read_text())
        self.assertEqual(fixture["inputs"], IDS)
        self.assertEqual(fixture["condition"], COND)

    def test_every_allowed_environment_and_workflow_pair_is_accepted(self):
        for env, e in POLICY["github"]["environments"].items():
            for wf in e["workflows"]:
                with self.subTest(env=env, wf=wf):
                    self.assertTrue(wif.evaluate(COND, claims(environment=env, job_workflow_ref=WF + wf + "@refs/heads/main")))

    def test_negative_claim_sets_are_rejected(self):
        cases = {
            "branch": claims(ref="refs/heads/feature", job_workflow_ref=WF + "campaign.yml@refs/heads/feature"),
            "pull request": claims(ref="refs/pull/1/merge"),
            "tag": claims(ref="refs/tags/v1.0.0"),
            "other repository id": claims(repository_id="2000003"),
            "other owner id": claims(repository_owner_id="1000002"),
            "no environment": claims(environment=None),
            "unknown environment": claims(environment="gcp-other"),
            "environment with another workflow": claims(environment="gcp-publish"),
            "workflow from a branch": claims(job_workflow_ref=WF + "campaign.yml@refs/heads/dev"),
            "workflow from another repository": claims(job_workflow_ref="evil/repo/.github/workflows/campaign.yml@refs/heads/main"),
            "cleanup environment from publish workflow": claims(environment="gcp-campaign-cleanup", job_workflow_ref=WF + "publish.yml@refs/heads/main"),
            "missing workflow claim": claims(job_workflow_ref=None),
            "missing ref claim": claims(ref=None),
            "renamed repository with same name, other id": claims(repository_id="9999999"),
        }
        for name, c in cases.items():
            with self.subTest(case=name):
                self.assertFalse(wif.evaluate(COND, c))

    def test_names_are_refused_as_ids(self):
        with self.assertRaises(ValueError):
            wif.condition(POLICY, "example-owner", IDS["repository_id"], IDS["repository"])
        with self.assertRaises(ValueError):
            wif.condition(POLICY, IDS["owner_id"], IDS["repository_id"], "no-slash")

    def test_evaluator_rejects_unsupported_syntax(self):
        with self.assertRaises(ValueError):
            wif.evaluate('assertion.ref.startsWith("refs/")', {"ref": "refs/heads/main"})

    def test_subject_fits_the_127_character_limit(self):
        for env in POLICY["github"]["environments"]:
            self.assertLessEqual(len("repo:" + IDS["repository"] + ":environment:" + env), 127)


if __name__ == "__main__":
    unittest.main()
