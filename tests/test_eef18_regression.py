"""EEF-18: IPv6 false positive of the published kit 1.0.0 (found in A-16.1). Synthetic cases only.

The kit's IPv6 rule matches Python slices such as `[::2]` (it reads `::2` as an address). The
published kit is immutable, so this file does not change it. The expected-failure test documents
the defect. When a kit 1.0.1 fixes it, the test passes unexpectedly and the suite fails, and the
marker must then be removed. The guard tests keep real detections required for any fix.
"""

from __future__ import annotations

import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eef.core.sanitize import Sanitizer  # noqa: E402

SLICES = ("rows[::2]", "rc = self._wait(*self._call('POST', url)[::2])", "x[::-1]", "a[1::3]")


def _addr(*groups: str) -> str:
    return ":".join(groups)  # built at runtime: no literal address in the repository


class Eef18(unittest.TestCase):
    @unittest.expectedFailure
    def test_python_slices_are_not_ipv6_addresses(self):
        s = Sanitizer()
        for code in SLICES:
            self.assertNotIn("ipv6", s.findings(code), code)

    def test_real_addresses_stay_detected(self):
        s = Sanitizer()
        real = _addr("2a00", "1450", "4001", "80b", "", "200e")
        self.assertIn("ipv6", s.findings(f"caller {real}"))
        self.assertIn("ipv6", s.findings(f"http://[{real}]:8080/x"))   # bracketed URL host
        self.assertIn("ipv6", s.findings(_addr("fe80", "", "1") + "%eth0"))

    def test_documentation_and_loopback_stay_allowed(self):
        s = Sanitizer()
        for ok in ("::1", _addr("2001", "db8", "", "1")):
            self.assertNotIn("ipv6", s.findings(f"x {ok} y"), ok)

    def test_the_known_false_positive_is_present_in_1_0_0(self):
        self.assertIn("ipv6", Sanitizer().findings("rows[::2]"))
        version = (ROOT / "eef" / "VERSION").read_text().strip()
        self.assertEqual(version, "1.0.0", "update EEF-18 when the vendored kit changes")


if __name__ == "__main__":
    unittest.main()
