import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools" / "release"))
import check16  # noqa: E402

BA_REAL_LOOKING = "-".join(["01AB2C", "3D4E5F", "6A7B8C"])  # synthetic, built at runtime
TOKEN = "ya29." + "a1B2c3D4e5" * 3


class Leaks(unittest.TestCase):
    def test_placeholders_pass(self):
        text = ("pdr-s01-abc123 pdr-s02-0f0f0f " + "-".join(["0" * 6] * 3) +
                " pdr-s02-admin@pdr-s02-0f0f0f" + ".iam.gserviceaccount" + ".com owner@example.com")
        self.assertEqual(check16.leaks_in(text), [])

    def test_real_looking_values_fail(self):
        spike = "pdr-s02-" + "a1b2c3"
        text = f"{TOKEN} {BA_REAL_LOOKING} {spike} x@{spike}" + ".iam.gserviceaccount" + ".com"
        self.assertEqual(check16.leaks_in(text), ["access token", "billing account", "real-looking spike project id",
                                                  "service account e-mail"])


class Rulesets(unittest.TestCase):
    RS = {"name": "protect-main", "enforcement": "active", "target": "branch", "bypass_actors": [],
          "conditions": {"ref_name": {"include": ["refs/heads/main"]}},
          "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}, {"type": "pull_request", "parameters": {}},
                    {"type": "required_status_checks", "parameters": {"required_status_checks": [{"context": "python"}]}}]}

    def test_effective_ruleset_passes(self):
        self.assertEqual(check16.evaluate_rulesets([self.RS])[0], "pass")

    def test_gaps_fail(self):
        import copy
        no_pr = copy.deepcopy(self.RS)
        no_pr["rules"] = [r for r in no_pr["rules"] if r["type"] != "pull_request"]
        bypass = dict(copy.deepcopy(self.RS), bypass_actors=[{"actor_type": "RepositoryRole"}])
        evaluate = dict(copy.deepcopy(self.RS), enforcement="evaluate")
        other = copy.deepcopy(self.RS)
        other["conditions"]["ref_name"]["include"] = ["refs/heads/dev"]
        for rs in (no_pr, bypass, evaluate, other):
            self.assertEqual(check16.evaluate_rulesets([rs])[0], "fail")
        self.assertEqual(check16.evaluate_rulesets([])[0], "fail")


if __name__ == "__main__":
    unittest.main()
