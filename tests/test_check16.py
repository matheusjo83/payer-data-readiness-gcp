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


if __name__ == "__main__":
    unittest.main()
