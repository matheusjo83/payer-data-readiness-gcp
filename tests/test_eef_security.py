"""A-15 §4: adversarial sanitization and export-safety cases. Synthetic values only, built at
runtime (no literal credential shapes in the repository)."""

from __future__ import annotations

import base64
import gzip
import io
import json
import os
import sys
import tarfile
import tempfile
import unittest
import urllib.parse
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from eef.core import manifest, sanitize  # noqa: E402
from eef.core.sanitize import Sanitizer, scan_bytes, scan_path  # noqa: E402

A = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"


def aws_key_id() -> str:
    return "AK" + "IA" + (A[3:13] + "234567")


def aws_secret() -> str:
    return ("wJalrX" + "UtnFEMI" + "K7MDENG" + "bPxRfiCY" + "EXAMPLE" + "KEYabcd")[:40]


def azure_account_key() -> str:
    return base64.b64encode(bytes(range(64))).decode()


def jwt() -> str:
    seg = lambda d: base64.urlsafe_b64encode(json.dumps(d).encode()).decode().rstrip("=")  # noqa: E731
    return seg({"alg": "HS256", "typ": "JWT"}) + "." + seg({"sub": "synthetic-user", "n": 1}) + "." + "c2lnbmF0dXJlLXN5bnRoZXRpYw"


def kinds(findings):
    return {(f["kind"], f["detail"]) for f in findings}


class Identifiers(unittest.TestCase):
    def test_ipv6_detected_and_documentation_ranges_pass(self):
        s = Sanitizer()
        real = "2a00:" + "1450:4001:80b::200e"
        self.assertIn("ipv6", s.findings(f"caller {real} done"))
        self.assertIn("ipv6", s.findings("fe80::1%eth0 link-local"))
        for ok in ("::1", "2001:db8::1", "2001:0db8:85a3::8a2e:0370:7334", "12:30:45", "a::b::c", "std::vector", "10:00 UTC"):
            self.assertNotIn("ipv6", s.findings(f"x {ok} y"), ok)
        out = s.text(f"caller {real}")
        self.assertNotIn(real, out)
        self.assertIn("<ipv6-1>", out)

    def test_identifier_no_rule_knows_is_caught_only_when_registered(self):
        name = "acme-claims-prod-7731"  # synthetic resource name; no pattern can know it
        self.assertEqual(Sanitizer().findings(f"bucket {name}"), [])
        s = Sanitizer(secrets=[name])
        self.assertIn("registered secret", s.findings(f"bucket {name}"))
        self.assertNotIn(name, s.text(f"bucket {name}"))


class CloudCredentials(unittest.TestCase):
    def test_aws(self):
        s = Sanitizer()
        self.assertIn("aws access key id", s.findings(f"id={aws_key_id()}"))
        self.assertIn("aws secret access key", s.findings(f"aws_secret_access_key = {aws_secret()}"))
        out = s.text(f"key {aws_key_id()} aws_secret_access_key={aws_secret()}")
        self.assertNotIn(aws_key_id(), out)
        self.assertNotIn(aws_secret(), out)

    def test_azure(self):
        s = Sanitizer()
        conn = "DefaultEndpointsProtocol=https;AccountName=synthetic;AccountKey=" + azure_account_key() + ";EndpointSuffix=core.windows.net"
        self.assertIn("azure storage or service bus key", s.findings(conn))
        sas = "https://synthetic.blob.core.windows.net/c/x?sv=2024-01-01&se=2026-12-31&sp=r&sig=" + urllib.parse.quote(azure_account_key()[:43])
        self.assertIn("azure sas signature", s.findings(sas))
        cs = "abc" + "8Q~" + ("x" * 10 + "Y" * 10 + "z" * 11 + "12")
        self.assertIn("azure client secret", s.findings(f"secret: {cs}"))
        self.assertNotIn(azure_account_key(), s.text(conn))

    def test_generic_assignment_but_placeholders_pass(self):
        s = Sanitizer()
        self.assertIn("secret assignment", s.findings('"password": "Synthetic-Value-42"'))
        self.assertIn("secret assignment", s.findings("API_KEY=syntheticvalue123456"))
        for ok in ("password: <secret>", "password=${DB_PASSWORD}", "secret_id = var.secret", "password: short",
                   '"client secret": re.compile(r"x")', "api_key = os.environ.get('K')"):
            self.assertNotIn("secret assignment", s.findings(ok), ok)


class FragmentedAndEncoded(unittest.TestCase):
    def test_split_token(self):
        t = jwt()
        s = Sanitizer()
        for split in (t[:20] + "\n" + t[20:], '"' + t[:25] + '" + "' + t[25:] + '"', t[:30] + "\\\n" + t[30:]):
            self.assertTrue(any(k.endswith("jwt") for k in s.findings(split)), split)
        k = aws_key_id()
        self.assertIn("split aws access key id", s.findings(k[:8] + " " + k[8:]))

    def test_split_registered_secret_short_fragments(self):
        secret = "synthetic-token-" + "q7w8e9r0t1y2"
        s = Sanitizer(secrets=[secret])
        parts = [secret[i:i + 6] for i in range(0, len(secret), 6)]  # every part < FRAGMENT
        self.assertIn("split registered secret", s.findings("\n".join(parts)))

    def test_base64_and_url_and_entity_encoded(self):
        s = Sanitizer()
        payload = f"aws_secret_access_key={aws_secret()}"
        b64 = base64.b64encode(payload.encode()).decode()
        self.assertIn("base64-encoded aws secret access key", s.findings(f"blob: {b64}"))
        self.assertNotIn(b64, s.text(f"blob: {b64}"))
        email = "synthetic.person@" + "corp-mail.com"
        self.assertIn("url-encoded email", s.findings("q=" + urllib.parse.quote(email, safe="")))
        self.assertIn("entity-encoded email", s.findings(email.replace("@", "&#64;")))

    def test_benign_base64_is_not_flagged(self):
        b64 = base64.b64encode(b"just a synthetic sentence about FHIR resources").decode()
        self.assertEqual(Sanitizer().findings(b64), [])


def _tar(members: list[tuple[tarfile.TarInfo, bytes | None]]) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w", format=tarfile.USTAR_FORMAT) as tf:
        for info, data in members:
            tf.addfile(info, io.BytesIO(data) if data is not None else None)
    return buf.getvalue()


def _ti(name, data=b"", kind=tarfile.REGTYPE, link=""):
    ti = tarfile.TarInfo(name)
    ti.type, ti.size, ti.linkname, ti.mtime = kind, len(data) if kind == tarfile.REGTYPE else 0, link, 0
    return ti


class Archives(unittest.TestCase):
    def test_nested_archive_with_secret_inside(self):
        inner = _tar([(_ti("a.txt", f"key {aws_key_id()}".encode()), f"key {aws_key_id()}".encode())])
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr("inner.tar", inner)
        outer = gzip.compress(zbuf.getvalue(), mtime=0)
        f = scan_bytes("bundle.zip.gz", outer)
        self.assertIn(("sensitive value", "aws access key id"), kinds(f))

    def test_zip_traversal_symlink_and_encrypted_member(self):
        zbuf = io.BytesIO()
        with zipfile.ZipFile(zbuf, "w") as zf:
            zf.writestr("../../etc/evil.txt", "x")
            zf.writestr("C:/Windows/evil.txt", "x")
            link = zipfile.ZipInfo("link")
            link.external_attr = (0o120777 << 16)
            zf.writestr(link, "target")
        f = scan_bytes("x.zip", zbuf.getvalue())
        ebuf = io.BytesIO()
        with zipfile.ZipFile(ebuf, "w") as zf:
            zf.writestr("enc.txt", "opaque")
        raw = bytearray(ebuf.getvalue())  # set the "encrypted" flag in the local and central headers
        raw[raw.index(b"PK\x03\x04") + 6] |= 1
        raw[raw.index(b"PK\x01\x02") + 8] |= 1
        f += scan_bytes("e.zip", bytes(raw))
        k = {x["kind"] for x in f}
        self.assertIn("archive path traversal", k)
        self.assertIn("archive link or special member", k)
        self.assertIn("encrypted archive member cannot be verified", k)
        self.assertEqual(sum(x["kind"] == "archive path traversal" for x in f), 2)

    def test_tar_traversal_and_links(self):
        data = _tar([(_ti("../up.txt", b"x"), b"x"), (_ti("/abs.txt", b"x"), b"x"),
                     (_ti("s", kind=tarfile.SYMTYPE, link="/etc/passwd"), None),
                     (_ti("h", kind=tarfile.LNKTYPE, link="abs.txt"), None)])
        k = [x["kind"] for x in scan_bytes("x.tar", data)]
        self.assertEqual(k.count("archive path traversal"), 2)
        self.assertEqual(k.count("archive link or special member"), 2)

    def test_depth_limit(self):
        data = b"clean text"
        name = "x.txt"
        for _ in range(sanitize.MAX_DEPTH + 2):
            data, name = gzip.compress(data, mtime=0), name + ".gz"
        self.assertIn("archive nesting too deep", {x["kind"] for x in scan_bytes(name, data)})

    def test_decompression_bomb_is_bounded(self):
        old = sanitize.MAX_FILE_BYTES
        sanitize.MAX_FILE_BYTES = 1024 * 1024
        try:
            bomb = gzip.compress(b"\0" * (8 * 1024 * 1024), mtime=0)  # 8 MiB -> ~8 KiB
            self.assertLess(len(bomb), 64 * 1024)
            self.assertIn("decompression limit exceeded", {x["kind"] for x in scan_bytes("b.txt.gz", bomb)})
            zbuf = io.BytesIO()
            with zipfile.ZipFile(zbuf, "w", zipfile.ZIP_DEFLATED) as zf:
                zf.writestr("big.txt", b"a" * (4 * 1024 * 1024))
            self.assertIn("decompression limit exceeded", {x["kind"] for x in scan_bytes("b.zip", zbuf.getvalue())})
        finally:
            sanitize.MAX_FILE_BYTES = old

    def test_member_count_limit(self):
        old = sanitize.MAX_MEMBERS
        sanitize.MAX_MEMBERS = 5
        try:
            zbuf = io.BytesIO()
            with zipfile.ZipFile(zbuf, "w") as zf:
                for i in range(6):
                    zf.writestr(f"f{i}.txt", "x")
            self.assertIn("archive has too many members to verify", {x["kind"] for x in scan_bytes("m.zip", zbuf.getvalue())})
        finally:
            sanitize.MAX_MEMBERS = old

    def test_corrupt_archive_fails_safe(self):
        for name, data in (("c.zip", b"PK\x03\x04garbage"), ("c.tar", b"\x00" * 10 + b"junk" * 200), ("c.gz", b"\x1f\x8bgarbage")):
            self.assertTrue(scan_bytes(name, data), name)


class FilesystemTraversal(unittest.TestCase):
    def test_symlinks_are_findings_and_never_followed(self):
        with tempfile.TemporaryDirectory() as d, tempfile.TemporaryDirectory() as outside:
            (Path(outside) / "secret.txt").write_text(f"key {aws_key_id()}")
            root = Path(d) / "out"
            root.mkdir()
            (root / "ok.md").write_text("clean")
            os.symlink(Path(outside) / "secret.txt", root / "link.txt")
            os.symlink(outside, root / "linkdir")
            f = scan_path(root, root=root)
            k = kinds(f)
            self.assertIn(("symbolic link", ""), k)
            self.assertEqual(sum(x["kind"] == "symbolic link" for x in f), 2)
            self.assertNotIn(("sensitive value", "aws access key id"), k)   # target not read

    def test_fifo_is_a_finding(self):
        if not hasattr(os, "mkfifo"):
            self.skipTest("no mkfifo")
        with tempfile.TemporaryDirectory() as d:
            os.mkfifo(Path(d) / "pipe")
            self.assertIn("special file", {x["kind"] for x in scan_path(Path(d), root=Path(d))})


class ActiveContent(unittest.TestCase):
    def test_html_svg_vectors(self):
        cases = {
            '<a href="&#106;avascript:alert(1)">x</a>': "javascript url",
            '<a href="&#x6A;&#x61;vascript&colon;x">x</a>': "javascript url",
            '<iframe srcdoc="&lt;b&gt;x"></iframe>': "srcdoc attribute",
            '<a href="data:text/html;base64,PGI+">x</a>': "data url in a link or frame",
            '<base href="/">': "base or form element",
            '<svg><animate attributeName="href" to="x"/></svg>': "animation of a link attribute",
            '<svg><a xlink:href="https://example.org/x">x</a></svg>': "external reference",
            '<svg onload="x()"></svg>': "event handler attribute",
            '<svg><foreignObject/></svg>': "embedded frame or object",
        }
        for doc, kind in cases.items():
            for ext in (".html", ".svg"):
                self.assertIn(("active or external content", kind), kinds(scan_bytes("r" + ext, doc.encode())), doc)

    def test_svg_metadata(self):
        svg = b'<svg xmlns="http://www.w3.org/2000/svg"><metadata><rdf:RDF/></metadata></svg>'
        self.assertIn("svg metadata element", {x["kind"] for x in scan_bytes("d.svg", svg)})

    def test_markdown(self):
        self.assertIn(("active or external content", "external image"), kinds(scan_bytes("r.md", b"![x](//tracker.example.org/p.gif)")))
        self.assertIn(("active or external content", "embedded frame or object"), kinds(scan_bytes("r.md", b"<iframe src=x>")))

    def test_csv_formulas_with_leading_space(self):
        for cell in (" =1+1", "\u00a0=HYPERLINK(1)", "  @SUM(A1)", "\t=1", "|calc"):
            self.assertIn("csv formula cell", {x["kind"] for x in scan_bytes("t.csv", ("a,b\n1," + '"' + cell + '"' + "\n").encode())}, repr(cell))
            self.assertTrue(sanitize.csv_cell(cell).startswith("'"), repr(cell))
        for ok in ("-1.5", " 42", "text", "1e-3"):
            self.assertEqual(sanitize.csv_cell(ok), ok)

    def test_jpeg_and_pdf_metadata(self):
        jpeg = b"\xff\xd8\xff\xe1\x00\x10Exif\x00\x00MM\x00*" + b"\x00" * 16 + b"\xff\xd9"
        self.assertIn("jpeg exif metadata", {x["kind"] for x in scan_bytes("p.jpg", jpeg)})
        self.assertIn("pdf additional action", {x["kind"] for x in scan_bytes("d.pdf", b"%PDF-1.7 /AA << >>")})


class FailSafePublication(unittest.TestCase):
    def test_unknown_binary_is_not_proven(self):
        f = scan_bytes("blob.bin", bytes([0xff, 0xfe, 0x00, 0x81]) * 8)
        self.assertTrue(any("not proven" in x["kind"] for x in f))

    def test_scanner_exception_becomes_a_finding(self):
        class Boom(Sanitizer):
            def findings(self, text):
                raise RuntimeError("synthetic failure")
        f = scan_bytes("r.md", b"clean", Boom())
        self.assertEqual(f[0]["kind"], "scan error: sanitization not proven")

    def test_manifest_verify_rejects_unscanned_or_findings(self):
        import shutil
        src = ROOT / "docs" / "evidence" / "eef" / "retro" / "g08"
        with tempfile.TemporaryDirectory() as d:
            dst = Path(d) / "g08"
            shutil.copytree(src, dst)
            doc = json.loads((dst / "MANIFEST.json").read_text())
            for status in ("not_scanned", "findings", "unknown"):
                doc["entries"][0]["sanitization"]["status"] = status
                (dst / "MANIFEST.json").write_text(json.dumps(doc))
                self.assertTrue(any("sanitization not proven" in e for e in manifest.verify(dst / "MANIFEST.json")), status)


class RepositoryOutputsStayClean(unittest.TestCase):
    def test_retro_outputs_and_fixtures_have_no_findings(self):
        from eef.providers.gcp.patterns import PACK
        san = Sanitizer(packs=[PACK])
        for rel in ("docs/evidence/eef", "eef/fixtures", "eef/contracts", "eef/templates"):
            self.assertEqual(scan_path(ROOT / rel, san, root=ROOT), [], rel)


if __name__ == "__main__":
    unittest.main()
