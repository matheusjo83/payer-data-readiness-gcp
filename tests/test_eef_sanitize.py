"""EEF sanitization and export-format safety (A-14 §9). Every credential-like value here is
synthetic and built at runtime so no literal resembles a real secret in the repository."""

from __future__ import annotations

import gzip
import io
import sys
import tarfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eef.core.sanitize import Sanitizer, csv_cell, scan_bytes  # noqa: E402

JWT = "eyJ" + "a" * 20 + "." + "b" * 20 + "." + "c" * 12
GH = "gh" + "p_" + "Z" * 36
PEM = "-----BEGIN " + "PRIVATE KEY-----\nMII" + "A" * 40 + "\n-----END " + "PRIVATE KEY-----"
EMAIL = "alex" + "@" + "corp-mail.io"
IP = ".".join(["10", "20", "30", "40"])
HOME = "/" + "home/" + "alex/project"


def kinds(findings):
    return {f["kind"] if f["kind"] != "sensitive value" else f["detail"] for f in findings}


class NeutralRules(unittest.TestCase):
    def test_redacts_and_is_stable(self):
        s = Sanitizer()
        text = f"t={JWT} g={GH} {PEM} mail {EMAIL} ip {IP} path {HOME} again {EMAIL} Authorization: Bearer {'q' * 24}"
        out = s.text(text)
        for v in (JWT, GH, "MIIA", EMAIL, IP, "/home/alex", "q" * 24):
            self.assertNotIn(v, out)
        self.assertEqual(out.count("<email-1>"), 2)
        self.assertEqual(s.findings(out), [])
        self.assertEqual(Sanitizer().text(text), out)  # deterministic

    def test_documentation_values_pass(self):
        s = Sanitizer()
        text = "user@example.com 192.0.2.10 198.51.100.7 203.0.113.9 127.0.0.1 0.0.0.0 a@b.test noreply@anthropic.com version v1.2.3.4"
        self.assertEqual(s.text(text), text)

    def test_registered_secret_and_fragments(self):
        secret = "s3cr3t-" + "x" * 30
        s = Sanitizer(secrets=[secret])
        out = s.text(f"full {secret} and fragment {secret[5:25]}")
        self.assertNotIn(secret[5:25], out)
        self.assertIn("registered-secret", out)
        self.assertIn("registered secret", s.findings(secret[2:20]))

    def test_provider_pack_is_added(self):
        import re
        s = Sanitizer(packs=[{"synthetic account id": re.compile(r"\bacct-[0-9]{6}\b")}])
        self.assertEqual(s.text("acct-123456"), "<synthetic-account-id-1>")

    def test_url_credentials(self):
        s = Sanitizer()
        self.assertNotIn("pw", s.text("postgres://user:pw" + "@db.example.com/x"))


class FormatSafety(unittest.TestCase):
    def test_html_and_svg_active_content(self):
        bad = {"a.html": b"<p onclick=x()>", "b.svg": b"<svg><script>1</script></svg>", "c.html": b'<img src="https://x.example.com/a.png">',
               "d.svg": b'<svg><a xlink:href="javascript:alert(1)"/></svg>', "e.svg": b"<svg><foreignObject/></svg>",
               "f.html": b"<style>@import 'x.css';</style>", "g.html": b'<meta http-equiv="refresh" content="0;url=x">'}
        for name, data in bad.items():
            self.assertTrue(any(f["kind"] == "active or external content" for f in scan_bytes(name, data)), name)
        self.assertEqual(scan_bytes("ok.svg", b'<svg xmlns="http://www.w3.org/2000/svg"><rect/></svg>'), [])

    def test_markdown(self):
        self.assertTrue(scan_bytes("a.md", b"![x](https://tracker.example.com/p.png)"))
        self.assertTrue(scan_bytes("a.md", b"[x](javascript:alert(1))"))
        self.assertEqual(scan_bytes("a.md", b"# ok\n[rel](chart.svg)\n"), [])

    def test_csv_formula_injection(self):
        self.assertTrue(scan_bytes("a.csv", b'a,b\n1,"=HYPERLINK(""x"")"\n'))
        self.assertTrue(scan_bytes("a.csv", b"a\n@SUM(1)\n"))
        self.assertEqual(scan_bytes("a.csv", b"a,b\n-1.5,2e3\n"), [])
        self.assertEqual(csv_cell("=1+1"), "'=1+1")
        self.assertEqual(csv_cell("-3"), "-3")
        self.assertEqual(csv_cell(None), "")

    def test_png_metadata(self):
        def chunk(kind, data):
            import zlib
            return len(data).to_bytes(4, "big") + kind + data + zlib.crc32(kind + data).to_bytes(4, "big")
        sig = b"\x89PNG\r\n\x1a\n"
        ihdr = chunk(b"IHDR", b"\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00")
        clean = sig + ihdr + chunk(b"IEND", b"")
        meta = sig + ihdr + chunk(b"tEXt", b"Author\x00someone") + chunk(b"IEND", b"")
        self.assertEqual(scan_bytes("a.png", clean), [])
        self.assertIn("png metadata chunk tEXt", kinds(scan_bytes("a.png", meta)))

    def test_pdf_active_and_metadata(self):
        k = kinds(scan_bytes("a.pdf", b"%PDF-1.4 /OpenAction /JavaScript /Author (x) /URI (https://x)"))
        self.assertTrue({"pdf open action", "pdf javascript", "pdf author metadata", "pdf external link"} <= k)

    def test_archives_recursive_traversal_and_metadata(self):
        buf = io.BytesIO()
        with tarfile.open(fileobj=buf, mode="w:gz") as tf:
            for name, data in (("ok.txt", b"fine"), ("../escape.txt", b"x"), ("leak.json", EMAIL.encode())):
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                ti.mtime = 0
                tf.addfile(ti, io.BytesIO(data))
        k = kinds(scan_bytes("bundle.tar.gz", buf.getvalue()))
        self.assertIn("archive path traversal", k)
        self.assertIn("email", k)
        gz = gzip.compress(("ip " + IP).encode(), mtime=0)
        self.assertIn("ipv4", kinds(scan_bytes("x.log.gz", gz)))
        self.assertIn("gzip timestamp metadata", kinds(scan_bytes("y.txt.gz", gzip.compress(b"a", mtime=1700000000))))

    def test_nested_archive_depth_bounded(self):
        data = b"x"
        for _ in range(7):
            data = gzip.compress(data, mtime=0)
        self.assertIn("archive nesting too deep", kinds(scan_bytes("a" + ".gz" * 7, data)))


if __name__ == "__main__":
    unittest.main()
