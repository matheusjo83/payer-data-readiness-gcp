"""Evidence export (0.4-03): sanitized, checksummed, deterministic, upstream nested unchanged."""

import gzip
import hashlib
import io
import shutil
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.evidence import export as E  # noqa: E402

SA = "pdr-runner@pdr-control-x1." + "iam.gservice" + "account.com"


class Export(unittest.TestCase):
    def setUp(self):
        self.d = Path(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.d)
        src = self.d / "ev"
        (src / "sub").mkdir(parents=True)
        (src / "a.json").write_text('{"who": "%s"}\n' % SA)
        (src / "sub" / "b.txt.gz").write_bytes(gzip.compress(f"ran as {SA}\n".encode(), mtime=0))
        (src / "img.bin").write_bytes(bytes(range(256)) * 4)
        up = self.d / "upstream"
        up.mkdir()
        (up / "pkg.txt").write_text(f"upstream keeps its own text {SA}\n")
        self.src, self.up = src, up

    def unpack(self, path):
        with tarfile.open(path) as t:
            return {m.name: t.extractfile(m).read() for m in t.getmembers()}

    def test_sanitized_checksummed_and_nested_unchanged(self):
        out = self.d / "o" / "x.tar.gz"
        E.main(["--source", str(self.src), "--out", str(out), "--nest", f"upstream={self.up}"])
        files = self.unpack(out)
        self.assertNotIn(SA.encode(), files["evidence/a.json"])
        self.assertNotIn(SA.encode(), gzip.decompress(files["evidence/sub/b.txt.gz"]))
        self.assertIn(SA.encode(), files["nested/upstream/pkg.txt"])  # nested unchanged
        self.assertIn("evidence/img.bin", files["MANIFEST.json"].decode())  # listed as not sanitized
        for line in files["SHA256SUMS"].decode().splitlines():
            digest, name = line.split("  ", 1)
            self.assertEqual(hashlib.sha256(files[name]).hexdigest(), digest, name)
        self.assertEqual(out.with_name("x.tar.gz.sha256").read_text().split()[0], hashlib.sha256(out.read_bytes()).hexdigest())

    def test_deterministic(self):
        a, b = self.d / "a.tar.gz", self.d / "b.tar.gz"
        E.main(["--source", str(self.src), "--out", str(a)])
        (self.src / "a.json").touch()  # mtime changes must not change the bytes
        E.main(["--source", str(self.src), "--out", str(b)])
        self.assertEqual(a.read_bytes(), b.read_bytes())

    def test_bad_nest_name(self):
        with self.assertRaises(ValueError):
            E.build(self.src, {"../x": self.up})


if __name__ == "__main__":
    unittest.main()
