"""Supply-chain locks (SD-01, Q-18): every Python requirement used by CI or the installer is pinned
exactly and carries hashes; installs use --require-hashes; the Checkov lock matches the installer's
version. Level S."""

from __future__ import annotations

import json
import re
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQ = ROOT / "tools" / "requirements"


def entries(path: Path) -> dict[str, list[str]]:
    """name -> hashes, from a pip requirements file with continuation lines."""
    out: dict[str, list[str]] = {}
    current = None
    for raw in path.read_text().splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        m = re.match(r"^([A-Za-z0-9_.-]+)==([^\s\;]+)", line)
        if m:
            current = m.group(1).lower()
            out[current] = []
        elif line.startswith("--hash=sha256:") and current:
            out[current].append(line.split(":", 1)[1].rstrip(" \\"))
        elif not line.startswith(("--hash", ";")) and not line.startswith(("#",)):
            if not re.match(r"^[;\\]", line):
                raise AssertionError(f"{path.name}: unexpected line {line!r}")
    return out


class LockTest(unittest.TestCase):
    def test_every_pin_has_hashes(self):
        for name in ("dev.txt", "checkov.txt", "crypto.txt"):
            with self.subTest(file=name):
                found = entries(REQ / name)
                self.assertTrue(found)
                for pkg, hashes in found.items():
                    self.assertTrue(hashes, f"{name}: {pkg} without hashes")
                    for h in hashes:
                        self.assertRegex(h, r"^[0-9a-f]{64}$")

    def test_checkov_lock_matches_the_installer(self):
        version = re.search(r'CHECKOV_VERSION="?([0-9.]+)"?', (ROOT / "tools/terraform/install.sh").read_text()).group(1)
        self.assertIn(f"checkov=={version}", (REQ / "checkov.txt").read_text())
        self.assertEqual((REQ / "checkov.in").read_text().strip(), f"checkov=={version}")

    def test_installs_require_hashes(self):
        install = (ROOT / "tools/terraform/install.sh").read_text()
        self.assertIn("--require-hashes --no-deps", install)
        self.assertNotRegex(install, r'pip"? install [^\n]*"checkov==')
        ci = (ROOT / ".github/workflows/ci.yml").read_text()
        for line in ci.splitlines():
            if "pip install" in line:
                self.assertIn("--require-hashes", line)

    def test_audit_evidence_is_present(self):
        ev = ROOT / "docs/evidence/v0.3.0/supply-chain"
        self.assertTrue((ev / "pip-audit-checkov.json").exists())
        self.assertTrue((ev / "pip-audit-pyyaml.json").exists())


class CheckovIsolationTest(unittest.TestCase):
    """SD-02: Checkov runs only in its own job, without token, secrets or network."""

    def test_checkov_job_is_isolated(self):
        import yaml  # PyYAML, hash-locked dev dependency

        ci = yaml.safe_load((ROOT / ".github/workflows/ci.yml").read_text())
        self.assertEqual(ci["permissions"], {"contents": "read"})
        job = ci["jobs"]["checkov"]
        self.assertEqual(job.get("permissions"), {}, "the Checkov job token has no scope (A-07 §5)")
        text = json.dumps(job)
        for forbidden in ("secrets.", "github.token", "GITHUB_TOKEN", "id-token", "env"):
            self.assertNotIn(forbidden, text)
        self.assertIn("tools/terraform/checkov-isolated.sh", text)
        tf = json.dumps(ci["jobs"]["terraform"])
        self.assertIn('"PDR_CHECKOV": "separate"', tf)
        script = (ROOT / "tools/terraform/checkov-isolated.sh").read_text()
        self.assertIn("--require-hashes --no-deps", script)
        self.assertIn("env -i", script)
        self.assertIn("unshare", script)


if __name__ == "__main__":
    unittest.main()
