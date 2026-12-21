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
        self.assertIn("https://github.com/curl/curl/archive/curl-8_24_0.tar.gz", urls)  # the official vcpkg port source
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


class RecipePart2(unittest.TestCase):
    """Static consistency of the R1 recipe: lock, requirements, asset map, draft spec, Dockerfile (nothing built)."""
    D = ROOT / "candidates" / "duckdb-d"

    def lock(self):
        return {e["name"]: e for e in json.loads((self.D / "lock.json").read_bytes())}

    def test_01_lock_covers_every_source_and_matches_published_hashes(self):
        lock = self.lock()
        srcs = LR.parse_sources(SOURCES.read_bytes())
        self.assertEqual(set(lock), {s["name"] for s in srcs})
        for s in srcs:
            e = lock[s["name"]]
            self.assertEqual(e["url"], s["url"])
            self.assertEqual(e["provenance"]["hash_source"], "official-origin-https")
            for algo in ("sha256", "sha512"):
                if f"published_{algo}" in s:
                    self.assertEqual(e[algo], s[f"published_{algo}"], s["name"])

    def test_02_requirements_and_assets_derive_from_the_lock(self):
        lock = self.lock()
        req = [ln for ln in (self.D / "build-requirements.txt").read_text().splitlines() if ln and not ln.startswith("#")]
        wheels = {k[6:]: e for k, e in lock.items() if e["type"] == "wheel"}
        self.assertEqual(len(req), len(wheels))
        for ln in req:
            name, rest = ln.split("==", 1)
            self.assertIn(f"--hash=sha256:{wheels[name]['sha256']}", rest)
        assets = [ln.split() for ln in (self.D / "assets.txt").read_text().splitlines() if ln and not ln.startswith("#")]
        self.assertEqual({n for n, _ in assets}, {"openssl", "zlib", "croaring", "lz4", "curl", "postgresql"})
        for n, h in assets:
            self.assertEqual(h, lock[n]["sha512"])

    def test_03_draft_spec_matches_the_lock_and_is_not_loadable(self):
        d = json.loads((self.D / "spec.draft.json").read_bytes())
        self.assertTrue(d["status"].startswith("DRAFT"))
        lock = self.lock()
        for a in d["spec"]["acquisitions"]:
            self.assertEqual(a["sha256"], lock[a["name"]]["sha256"])
            self.assertIsNone(a["image_path"])
        # contract 1.3: the draft is a valid spec 1.1 (inputs, built module, inventory from the image), yet it stays
        # unloadable: it is not committed where the pipeline reads specs (doc 58 §7); its Dockerfile is back (doc 60)
        self.assertEqual(BP.parse_spec(json.dumps(d["spec"]).encode(), "duckdb-d")["built"], d["spec"]["built"])
        self.assertFalse((ROOT / BP.SPEC_DIR / "duckdb-d.json").exists())
        self.assertTrue((ROOT / d["spec"]["build"]["dockerfile"]).is_file())

    def test_04_held_out_dockerfile_is_traceable(self):
        """Held out of PR #37, reintegrated after policy 1.3.0 authorized its build (owner, 2026-12-21): the committed
        file is byte-identical to the recorded identity and to the policy's build authorization."""
        held = json.loads((self.D / "spec.draft.json").read_bytes())["held_out"]
        self.assertEqual(held["sha256"], "a5fd73416f02a395cba955ee29cdce78374c81ddfa56f309b1ac1314685c68ba")
        data = (self.D / "Dockerfile").read_bytes()
        self.assertEqual(hashlib.sha256(data).hexdigest(), held["sha256"])
        self.assertEqual(len(data), held["size"])
        self.assertEqual(hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest(), held["git_blob"])
        pol = json.loads((ROOT / "tools" / "security" / "gate" / "policy.json").read_bytes())
        self.assertIn(held["sha256"], [b["dockerfile_sha256"] for b in pol["build_authorizations"]])
        doc = (ROOT / "docs" / "58-r1-duckdb-d-offline.md").read_text()
        for v in (held["sha256"], held["git_blob"], held["commit"]):
            self.assertIn(v, doc)

    def test_05_build_recipe_never_downloads_and_blocks_vcpkg_origins(self):
        sh = (self.D / "build.sh").read_text()
        code = "\n".join(ln for ln in sh.splitlines() if not ln.lstrip().startswith("#"))
        for bad in ("curl ", "wget", "git clone", "http://", "https://", "--index-url", "allow_unsigned"):
            self.assertNotIn(bad, code)
        self.assertIn("x-block-origin", code)
        self.assertIn("--no-index", code)
        self.assertIn("--require-hashes", code)
        self.assertIn("ENABLE_EXTENSION_AUTOINSTALL=OFF", code)

    def test_06_inventory_generator(self):
        spec = importlib.util.spec_from_file_location("gen_inventory", self.D / "gen_inventory.py")
        gi = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(gi)
        import zipfile
        d = Path(tempfile.mkdtemp(prefix="pdr-gi-"))
        whl = d / "duckdb-1.5.6-cp312-cp312-linux_x86_64.whl"
        with zipfile.ZipFile(whl, "w") as z:
            z.writestr("_duckdb.cpython-312-x86_64-linux-gnu.so", b"module bytes")
        share = d / "share"
        for name, ver in (("openssl", "3.6.5#2"), ("roaring", "5.2.3"), ("vcpkg-cmake", "2024"), ("mystery", "1.0")):
            (share / name).mkdir(parents=True)
            (share / name / "vcpkg.spdx.json").write_text(json.dumps({"packages": [{"name": name, "versionInfo": ver}]}))
        inv = gi.inventory(whl, share)
        art = inv["artifacts"][0]
        self.assertEqual(art["sha256"], hashlib.sha256(b"module bytes").hexdigest())
        comps = {c["name"]: c for c in art["components"]}
        self.assertNotIn("vcpkg-cmake", comps)
        self.assertEqual(comps["openssl"]["version"], "3.6.5")
        self.assertTrue(comps["openssl"]["cpe"].startswith("cpe:2.3:a:openssl:openssl:3.6.5"))
        self.assertIsNone(comps["mystery"]["cpe"])  # unknown port: SG1 refuses it
        self.assertEqual(comps["roaring"]["cpe_status"], "inferred")
        self.assertNotIn("cpe_status", comps["openssl"])
        # contract 1.3: the inferred component names its verified source and a positive control
        from tools.security.gate import supplementary as SUP
        src = SUP.validate_source(comps["roaring"]["source"])
        lock = {e["name"]: e for e in json.loads((self.D / "lock.json").read_bytes())}
        draft = json.loads((self.D / "spec.draft.json").read_bytes())["spec"]
        acq = {a["context_path"]: a for a in draft["acquisitions"]}
        self.assertIsNone(acq[src["input"]]["image_path"])  # a build input
        self.assertTrue(acq[src["input"]]["url"].startswith(src["repo"] + "/archive/"))
        self.assertEqual(acq[src["input"]]["sha256"], lock["croaring"]["sha256"])
        self.assertEqual(gi.inventory(whl, share, gi.IMAGE_PREFIX)["artifacts"][0]["name"],
                         gi.IMAGE_PREFIX + "_duckdb.cpython-312-x86_64-linux-gnu.so")
        from tools.security import scan_compare as SC
        SC.check_inventory(inv)
