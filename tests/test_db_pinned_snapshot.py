"""Pinned scanner database snapshot (doc 65): the committed locator, the fetch of that exact archive (authorized host,
HTTPS, no redirect), exact match of archive, hash, build time and grant, freshness of at most 24 h for the whole use,
and fail-closed refusal on absence, divergence or expiry, never a fallback. Temporary git repositories, fake
openers and fake tools only: no network, no database download, no Docker, no scanner.
"""

from __future__ import annotations

import copy
import datetime as dt
import io
import json
import sys
import tempfile
import unittest
import urllib.error
import urllib.request
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
import sign_fixtures as S  # noqa: E402
from test_security_gate_b2 import env_anchor  # noqa: E402
from test_security_gate_r0 import DB_PATH, DB_SHA, FakeTools, Pipeline, db_locator, r0_policy  # noqa: E402
from test_security_gate_sign3gh import context, git  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate.contract import digest  # noqa: E402

BUILT = C.parse_utc(F.DB["status"]["built"])  # F.NOW - 2 h


class Snapshot(Pipeline):
    """The R0 synthetic candidate with the pinned-snapshot locator committed."""

    def repin(self, pol: dict) -> None:
        self.pol = pol
        self.seq = getattr(self, "seq", 2) + 1
        self.commit_anchor(env_anchor(self.keys, pol, sequence=self.seq))
        self.ctx = context(git(self.repo, "rev-parse", "HEAD"))
        self.trust = self.load()

    def locator(self, data: bytes | None) -> None:
        f = self.repo / BP.DB_LOCATOR
        if data is None:
            git(self.repo, "rm", "-q", BP.DB_LOCATOR)
        else:
            f.write_bytes(data)
            git(self.repo, "add", "-A")
        git(self.repo, "commit", "-qm", "locator")
        self.ctx = context(git(self.repo, "rev-parse", "HEAD"))

    def refused(self, code: str, tools=None, **kw) -> FakeTools:
        tools = tools or FakeTools()
        with self.assertRaises(BP.PipelineError) as cm:
            self.run_bp(tools, **kw)
        self.assertEqual(cm.exception.code, code, str(cm.exception))
        return tools

    def kinds(self, tools) -> list[str]:
        return [c[0] for c in tools.calls]

    # ------------------------------------------------------------------ the exact archive
    def test_01_fetches_exactly_the_pinned_archive_once(self):
        _, tools = self.run_bp()
        self.assertEqual([c for c in tools.calls if c[0] == "db-fetch"], [("db-fetch", DB_PATH)])
        self.assertEqual(self.kinds(tools)[-5:], ["db-fetch", "db-import", "scan", "scan", "scan"])

    def test_02_locator_absent_refuses_before_any_pull_or_build(self):
        self.locator(None)
        tools = self.refused("db_locator_missing")
        self.assertEqual(self.kinds(tools), ["fetch"])  # SG0 acquisitions only; nothing pulled or built

    def test_03_invalid_locator_refuses_before_any_pull_or_build(self):
        good = json.loads(db_locator())
        bad = [dict(good, extra=1), dict(good, schema="pdr.vulnerability-db-locator/2.0"), dict(good, path="latest.json"),
               dict(good, path="../v5/" + DB_PATH), dict(good, path="https://elsewhere.invalid/" + DB_PATH),
               dict(good, path=DB_PATH.replace(".tar.zst", ".tar.gz")), dict(good, schema_version="v6.1.11"),
               dict(good, sha256="A" * 64), dict(good, built="yesterday")]
        for b in bad:
            with self.subTest(b=b):
                self.locator(json.dumps(b).encode())
                tools = self.refused("db_locator_invalid")
                self.assertEqual(self.kinds(tools), ["fetch"])
        self.locator(b"not json")
        self.refused("db_locator_invalid")

    def test_04_locator_naming_another_snapshot_than_the_grant_refuses(self):
        for changes in ({"sha256": "7" * 64}, {"built": "2026-12-14T07:00:00Z"}):
            with self.subTest(changes=changes):
                self.locator(db_locator(**changes))
                tools = self.refused("db_locator_mismatch")
                self.assertEqual(self.kinds(tools), ["fetch"])

    def test_05_locator_read_from_the_commit_not_the_working_tree(self):
        (self.repo / BP.DB_LOCATOR).write_bytes(db_locator(sha256="7" * 64))  # uncommitted edit: ignored
        _, tools = self.run_bp()
        self.assertIn("db-import", self.kinds(tools))

    def test_06_archive_with_another_hash_refused_before_import(self):
        tools = FakeTools()
        tools.db_bytes = b"the next day's database"
        self.refused("db_mismatch", tools)
        self.assertNotIn("db-import", self.kinds(tools))
        self.assertEqual(self.kinds(tools).count("db-fetch"), 1)

    def test_07_unavailable_archive_refused_without_fallback(self):
        class Gone(FakeTools):
            def db_fetch(self, dest, path):
                self.calls.append(("db-fetch", path))
                raise BP.PipelineError("pinned database unavailable: HTTPError", "db_unavailable")
        tools = self.refused("db_unavailable", Gone())
        self.assertEqual([c for c in tools.calls if c[0] == "db-fetch"], [("db-fetch", DB_PATH)])  # no second try
        self.assertNotIn("db-import", self.kinds(tools))

    # ------------------------------------------------------------------ at most 24 h for the whole use
    def wide_grant_policy(self, start=BUILT + dt.timedelta(hours=1)) -> dict:
        """The R0 policy with a 24 h scan grant, so only the database age can expire in these runs."""
        pol = r0_policy()
        p = copy.deepcopy(pol["policy"])
        tool = next(t["reference"] for t in p["tool_authorizations"] if t["role"] == "vulnerability-scan")
        p["tool_grants"] = [g for g in p["tool_grants"] if g["action"] != "tool-execution"] + [
            S.grant(tool, "tool-execution", hours=24, start=start,
                    db={"sha256": DB_SHA, "built": F.DB["status"]["built"]})]
        return dict(pol, policy=p, sha256=digest(p))

    def test_08_snapshot_older_than_24h_at_start_refused_before_any_pull_or_build(self):
        self.repin(self.wide_grant_policy())
        tools = self.refused("db_expired", clock=C.FixedClock(BUILT + dt.timedelta(hours=24, seconds=1)))
        self.assertEqual(self.kinds(tools), ["fetch"])

    def test_09_snapshot_expiring_during_the_run_stops_before_the_next_use(self):
        self.repin(self.wide_grant_policy())
        late = BUILT + dt.timedelta(hours=24, seconds=1)
        ok = F.NOW
        # clock reads: start, download, import, conventional scan, compiled scan
        for n, stop in ((1, "db-fetch"), (2, "db-import"), (3, "scan"), (4, None)):
            with self.subTest(expires_before=n):
                tools = self.refused("db_expired", clock=C.FixedClock(*([ok] * n), late))
                kinds = self.kinds(tools)
                if stop == "scan":
                    self.assertEqual(kinds.count("scan"), 0)
                elif stop is None:
                    self.assertEqual(kinds.count("scan"), 1)  # the compiled scan never runs
                else:
                    self.assertNotIn(stop, kinds)

    def test_10_grant_expiring_during_the_run_stops(self):
        # r0 grants: valid from NOW - 1 h for 12 h; the snapshot (NOW - 2 h) is still fresh at NOW + 11.5 h
        tools = self.refused("tool_grant_expired", clock=C.FixedClock(F.NOW, F.NOW, F.NOW, F.NOW + dt.timedelta(hours=11, minutes=30)))
        self.assertEqual(self.kinds(tools).count("scan"), 0)
        self.refused("tool_grant_expired", clock=C.FixedClock(F.NOW - dt.timedelta(hours=2)))  # not yet valid

    def test_11_clock_before_the_snapshot_was_built_refused(self):
        self.repin(self.wide_grant_policy(start=BUILT - dt.timedelta(hours=1)))
        self.refused("db_expired", clock=C.FixedClock(BUILT - dt.timedelta(minutes=1)))


for _name in [n for n in dir(Pipeline) if n.startswith("test_")]:  # inherited setUp only: its tests run in their module
    setattr(Snapshot, _name, None)


class DriverClock(unittest.TestCase):
    def test_the_driver_passes_the_real_clock(self):
        from tools.security.gate import candidate_run as CR
        with mock.patch.object(CR.BP, "load_spec", return_value={}), mock.patch.object(CR.BP, "run", return_value="made") as run:
            self.assertEqual(CR.spec_pipeline(Path("/nonexistent"))({"commit": "c"}, None, None, Path("/w"), candidate="x"), "made")
        self.assertIsInstance(run.call_args.kwargs["clock"], C.SystemClock)


# ---------------------------------------------------------------------- the real adapter (fake opener, no network)
class Response(io.BytesIO):
    def __init__(self, data: bytes, url: str):
        super().__init__(data)
        self.url = url

    def geturl(self):
        return self.url

    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


class Adapter(unittest.TestCase):
    def setUp(self):
        self.dest = Path(tempfile.mkdtemp(prefix="pdr-db-"))
        self.addCleanup(lambda: __import__("shutil").rmtree(self.dest, True))
        self.urls = []

    def opener(self, data=b"archive", served_from=None, error=None):
        def open_(req, timeout=None):
            self.urls.append(req.full_url)
            if error:
                raise error
            return Response(data, served_from or req.full_url)
        return open_

    def test_01_exact_url_on_the_authorized_host_over_https(self):
        out = BP.Tools(db_opener=self.opener()).db_fetch(self.dest, DB_PATH)
        self.assertEqual(self.urls, ["https://grype.anchore.io/databases/v6/" + DB_PATH])
        self.assertEqual(out.read_bytes(), b"archive")
        self.assertEqual(BP.DB_BASE, "https://grype.anchore.io/databases/v6/")

    def test_02_served_from_another_address_refused_and_nothing_written(self):
        for other in ("https://elsewhere.invalid/" + DB_PATH, "http://grype.anchore.io/databases/v6/" + DB_PATH,
                      "https://grype.anchore.io/databases/v6/latest.json"):
            with self.subTest(other=other):
                with self.assertRaises(BP.PipelineError) as cm:
                    BP.Tools(db_opener=self.opener(served_from=other)).db_fetch(self.dest, DB_PATH)
                self.assertEqual(cm.exception.code, "origin_not_authorized")
                self.assertFalse((self.dest / DB_PATH).exists())

    def test_03_redirects_are_refused_by_the_default_opener(self):
        handler = BP._NoRedirect()
        req = urllib.request.Request("https://grype.anchore.io/databases/v6/" + DB_PATH)
        for code in (301, 302, 303, 307, 308):
            with self.assertRaises(BP.PipelineError) as cm:
                handler.redirect_request(req, None, code, "moved", {}, "https://elsewhere.invalid/x")
            self.assertEqual(cm.exception.code, "origin_not_authorized")
        default = BP.Tools().db_opener.__self__
        self.assertTrue(any(isinstance(h, BP._NoRedirect) for h in default.handlers))
        self.assertFalse(any(type(h) is urllib.request.HTTPRedirectHandler for h in default.handlers))

    def test_04_unavailable_is_refused(self):
        url = "https://grype.anchore.io/databases/v6/" + DB_PATH
        for err in (urllib.error.HTTPError(url, 404, "Not Found", {}, None), urllib.error.HTTPError(url, 503, "busy", {}, None),
                    urllib.error.URLError("unreachable"), TimeoutError("timed out"), ConnectionResetError()):
            with self.subTest(err=type(err).__name__):
                with self.assertRaises(BP.PipelineError) as cm:
                    BP.Tools(db_opener=self.opener(error=err)).db_fetch(self.dest, DB_PATH)
                self.assertEqual(cm.exception.code, "db_unavailable")

    def test_05_name_must_be_a_pinned_archive_name(self):
        for bad in ("latest.json", "../" + DB_PATH, "/" + DB_PATH, DB_PATH + "?x=1", "", None):
            with self.subTest(bad=bad):
                with self.assertRaises(BP.PipelineError) as cm:
                    BP.Tools(db_opener=self.opener()).db_fetch(self.dest, bad)
                self.assertEqual(cm.exception.code, "db_locator_invalid")
        self.assertEqual(self.urls, [])

    def test_06_size_bound(self):
        with mock.patch.object(BP, "MAX_FETCH_BYTES", 3):
            with self.assertRaises(BP.PipelineError) as cm:
                BP.Tools(db_opener=self.opener(data=b"four")).db_fetch(self.dest, DB_PATH)
        self.assertEqual(cm.exception.code, "artifact_too_large")

    def test_07_no_listing_is_ever_read(self):
        src = (ROOT / "tools" / "security" / "gate" / "build_pipeline.py").read_text()
        self.assertNotIn("latest.json", src)
        self.assertNotIn("DB_LISTING", src)


if __name__ == "__main__":
    unittest.main()
