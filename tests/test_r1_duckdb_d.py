"""R1 DuckDB D (offline): lock recorder, sources list, in-container selfcheck. Fakes only: no network, no DuckDB."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import lock_record as LR  # noqa: E402

SOURCES = ROOT / "candidates" / "duckdb-d" / "sources.json"
PINS = {"802a345bb627435d2a05d63cb74454fa98b60b5e", "069cc9f9b5be802405797faecc284961b07c70ef",
        "4bc690dba4496c765777a0269d48fdbaff7cdc11", "318dabb2474fc3789b0199301a2e661e19c1b4fc",
        "ac7595b0a1305bea3d4cfaca763b0ce964c763a2"}


def load_selfcheck():
    spec = importlib.util.spec_from_file_location("selfcheck", ROOT / "candidates" / "duckdb-d" / "selfcheck.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


class FakeTools(BP.Tools):
    def __init__(self, bodies):
        super().__init__()
        self.bodies, self.urls = bodies, []

    def fetch(self, url, dest):
        self.urls.append(url)
        Path(dest).write_bytes(self.bodies[url])


class LockRecord(unittest.TestCase):
    def test_01_sources_list_is_valid_and_pins_the_adr_commits(self):
        srcs = LR.parse_sources(SOURCES.read_bytes())
        urls = " ".join(s["url"] for s in srcs)
        for c in PINS:
            self.assertIn(c, urls)
        self.assertTrue(all(s["url"].startswith("https://") for s in srcs))
        self.assertIn("https://curl.se/download/curl-8.24.0.tar.xz", urls)
        self.assertIn("postgresql-18.7.tar.bz2", urls)

    def test_02_records_hashes_never_typed(self):
        srcs = [{"name": "a", "type": "source-archive", "url": "https://x.invalid/a", "version": "1", "platform": "source",
                 "license": "MIT"}]
        out = LR.record(srcs, FakeTools({"https://x.invalid/a": b"abc"}))
        self.assertEqual(out[0]["sha256"], hashlib.sha256(b"abc").hexdigest())
        self.assertEqual(out[0]["sha512"], hashlib.sha512(b"abc").hexdigest())
        self.assertEqual(out[0]["size"], 3)
        self.assertEqual(out[0]["provenance"], {"source": "https://x.invalid/a", "hash_source": "official-origin-https"})

    def test_03_bad_sources_refused(self):
        base = {"name": "a", "type": "t", "url": "https://x.invalid/a", "version": "1", "platform": "p", "license": "l"}
        for bad in ([dict(base, sha256="0" * 64)], [dict(base, url="http://x.invalid/a")], [base, dict(base)],
                    [{k: v for k, v in base.items() if k != "license"}]):
            with self.subTest(str(bad)[:50]), self.assertRaises(ValueError):
                LR.parse_sources(json.dumps({"schema": LR.SCHEMA, "sources": bad}).encode())

    def test_04_second_recording_must_match(self):
        a = [{"name": "a", "sha256": "1" * 64}, {"name": "b", "sha256": "2" * 64}]
        self.assertEqual(LR.compare(a, a), [])
        self.assertEqual(LR.compare([{"name": "a", "sha256": "9" * 64}], a), ["a", "b"])


class FakeCon:
    def __init__(self, *, ext_mode="STATICALLY_LINKED", source="069cc9f9b5", unsigned="false", lake_rows=None):
        self.ext_mode, self.source, self.unsigned = ext_mode, source, unsigned
        self.lake_rows = lake_rows or [(1, "a"), (2, "b"), (3, "c")]
        self.sql = []
        self._rows = []

    def execute(self, q):
        self.sql.append(q)
        if "pragma_version" in q:
            self._rows = [(self.source,)]
        elif "duckdb_extensions" in q:
            self._rows = [(e, True, self.ext_mode) for e in ("httpfs", "postgres_scanner", "ducklake")]
        elif "current_setting('allow_unsigned_extensions')" in q:
            self._rows = [(self.unsigned,)]
        elif "current_setting" in q:
            self._rows = [("false",)]
        elif "duckdb_functions" in q:
            self._rows = [("postgres_scan",), ("ducklake_snapshots",)]
        elif "duckdb_settings" in q:
            self._rows = [("s3_region",)]
        elif "at (version => 2)" in q:
            self._rows = self.lake_rows[:2]
        elif q.startswith("select id, v from lake.t"):
            self._rows = self.lake_rows
        else:
            self._rows = []
        return self

    def fetchone(self):
        return self._rows[0]

    def fetchall(self):
        return self._rows

    def close(self):
        pass


class FakeDuckDB:
    def __init__(self, version="1.5.6", **kw):
        self.__version__, self.kw, self.config = version, kw, None

    def connect(self, config):
        self.config = config
        return FakeCon(**self.kw)


class SelfCheck(unittest.TestCase):
    def setUp(self):
        self.m = load_selfcheck()
        self.work = tempfile.mkdtemp(prefix="pdr-sc-")

    def test_01_all_checks_pass_on_the_expected_build(self):
        fake = FakeDuckDB()
        res = self.m.checks(fake, self.work)
        self.assertTrue(all(res.values()), res)
        self.assertEqual(fake.config["autoinstall_known_extensions"], "false")
        self.assertEqual(fake.config["allow_unsigned_extensions"], "false")

    def test_02_each_deviation_fails_its_check(self):
        cases = {"version": FakeDuckDB(version="1.5.7"), "source": FakeDuckDB(source="abcdef01"),
                 "extensions": FakeDuckDB(ext_mode="REPOSITORY"), "settings": FakeDuckDB(unsigned="true"),
                 "ducklake": FakeDuckDB(lake_rows=[(1, "a"), (2, "x"), (3, "c")])}
        for check, fake in cases.items():
            with self.subTest(check):
                res = self.m.checks(fake, self.work)
                self.assertFalse(res[check])

    def test_03_extension_file_present_fails(self):
        ext = Path(self.work) / "ext" / "v1.5.6" / "linux_amd64"
        ext.mkdir(parents=True)
        (ext / "httpfs.duckdb_extension").write_bytes(b"x")
        self.assertFalse(self.m.checks(FakeDuckDB(), self.work)["extension_dir"])

    def test_04_no_install_or_load_statement(self):
        fake = FakeDuckDB()
        con_sql = []
        orig = fake.connect

        def spy(config):
            c = orig(config)
            con_sql.append(c)
            return c
        fake.connect = spy
        self.m.checks(fake, self.work)
        sql = " ".join(con_sql[0].sql).lower()
        self.assertNotIn("install ", sql)
        self.assertNotIn("load ", sql)


if __name__ == "__main__":
    unittest.main()
