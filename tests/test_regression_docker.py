"""The local-regression docker wrapper never reaches another stack's containers."""

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "tools" / "bench"))
import regression_docker as R  # noqa: E402


class Wrapper(unittest.TestCase):
    def test_names_are_rewritten(self):
        self.assertEqual(R.rewrite(["restart", "payer-fhir-server", "payer-fhir-server-provider"]),
                         ["restart", "pdrbench-fhir-server", "pdrbench-fhir-server-provider"])
        self.assertEqual(R.rewrite(["exec", "payer-fhir-auth", "python", "-I", "/opt/auth/server.py"])[1], "pdrbench-fhir-auth")

    def test_ps_is_scoped(self):
        out = R.rewrite(["ps", "--format", "{{.Names}}", "--filter", "name=payer-"])
        self.assertIn("label=com.docker.compose.project=pdrbench", out)
        self.assertIn("name=pdrbench-", out)

    def test_network_outside_the_project_refused(self):
        self.assertEqual(R.rewrite(["network", "disconnect", "pdrbench_default", "payer-fhir-server-provider"])[3],
                         "pdrbench-fhir-server-provider")
        with self.assertRaises(R.Refused):
            R.rewrite(["network", "disconnect", "bridge", "payer-fhir-server-provider"])

    def test_destructive_and_other_verbs_refused(self):
        for argv in (["rm", "payer-fhir-server"], ["system", "prune"], ["volume", "rm", "x"], ["image", "rm", "x"],
                     ["run", "alpine"], ["compose", "-p", "other", "down"]):
            with self.subTest(argv=argv), self.assertRaises(R.Refused):
                R.rewrite(argv)


if __name__ == "__main__":
    unittest.main()
