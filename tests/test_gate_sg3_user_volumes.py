"""SG3 on the user and the volumes an image declares (gate 1.13.0, doc 87). pdr: security-relevant

The question of every case: could Docker run this image as root, or give it a writable folder, while SG3 says it cannot?
`docker_user` and `go_object` below are small independent models of the two readers that decide it in reality
(moby/sys/user and Go's encoding/json), used only to compare. Synthetic archives; no Docker, no container.
"""

from __future__ import annotations

import io
import json
import random
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
import test_security_gate_b2 as B2  # noqa: E402
import test_security_gate_r0 as R0  # noqa: E402
from tools.security.gate import build_pipeline as BP  # noqa: E402
from tools.security.gate import candidate_run as CR  # noqa: E402
from tools.security.gate import sg3_image as SG3  # noqa: E402

LAYER = F.layer([("etc", "dir", None), ("etc/passwd", "file", b"root:x:0:0::/:\napp:x:0:0::/:\nnonroot:x:65532:65532::/:\n10001:x:0:0::/:\n")])
TOP = '{"architecture":"amd64","os":"linux",%s,"rootfs":{"type":"layers","diff_ids":@IDS@}}'


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.archive = Path(d.name) / "i.tar"

    def sg3(self, **kw) -> dict:
        iid = F.image_archive(self.archive, [LAYER], **kw)
        return SG3.check("x", archive=self.archive, pol=F.policy(), expected_image_id=iid, expected_binaries={})

    def raw(self, text) -> dict:
        return self.sg3(raw_config=text)

    def config(self, obj) -> dict:
        return self.raw(TOP % ('"config":' + json.dumps({"Cmd": ["/app"], **obj})))

    def refused(self, r: dict, *codes) -> None:
        self.assertEqual(r["status"], "block")
        self.assertEqual(B2.codes(r) - {"command_absent"}, set(codes), r["reasons"])


# ------------------------------------------------------------------------------------------------ user
class User(Base):
    def test_01_accepted_only_in_plain_decimal(self):
        for u in ("10001", "1", "65532:65532", "10001:10001", "2147483647", "2147483647:2147483647"):
            r = self.sg3(user=u)
            self.assertEqual(r["status"], "pass", (u, r["reasons"]))
            self.assertEqual((r["evidence"]["user"], r["evidence"]["volumes"]), (u, {}))

    def test_02_root_in_every_form(self):
        for u in (None, "", "0", "00", "0000000000000", "+0", "-0", "+000", "0:0", "0:10001", "00:10001", "root", "root:root", "root:10001", "0:", "root:",
                  "ROOT", "Root", ":", ":0", ":10001", ":app", "::error::x", " ", " 0", "0 ", "\t0", "0\n", " root", "root\n", "0:0:0"):
            with self.subTest(u):
                self.refused(self.sg3(user=u), "runs_as_root")

    def test_03_what_cannot_be_proven(self):
        for u in ("app", "nonroot", "nonroot:nonroot", "toor", "10001:root", "10001:app", "10001:", "10001:10001:0", "10001:0:0", "010001", "10001:010",
                  "+10001", "-1", "-10001", "1_0", "0_0", "0x0", "0x2711", "0b0", "0o0", "1e4", "1.0", "0.0", "10001 ", " 10001", "10001\n", "10001\x00",
                  "2147483648", "4294967295", "4294967296", "4294977297", "9" * 10, "9" * 400, "10001:2147483648", "\u0660", "\uff10", "\u0661\u0660", "\u00b2",
                  "r\u043e\u043et", "ro\u200bot", "$UID", "${UID}", "10001,0", "10001;0", "10001/0", "%23", "error::x"):
            with self.subTest(ascii(u)[:40]):
                self.refused(self.sg3(user=u), "user_not_proven")

    def test_04_other_types(self):
        for u in (0, 10001, 1.5, True, False, [], ["10001"], {}, {"uid": 10001}):
            with self.subTest(repr(u)):
                self.refused(self.sg3(user=u), "user_not_proven")

    def test_05_a_name_is_refused_whatever_the_image_says_it_is(self):
        """The same configuration, `USER app`, is root or not depending on a file any later layer may replace."""
        for passwd in (b"app:x:10001:10001::/:\n", b"app:x:0:0::/:\n", b""):
            iid = F.image_archive(self.archive, [LAYER, F.layer([("etc/passwd", "file", passwd)])], user="app")
            self.refused(SG3.check("x", archive=self.archive, pol=F.policy(), expected_image_id=iid, expected_binaries={}), "user_not_proven")

    def test_06_the_value_is_never_repeated_in_the_reason(self):
        for u in ("::error::x", "##[error]x", "a\nb", "s3cret"):
            r = self.sg3(user=u)
            self.assertNotIn(u, json.dumps(r["reasons"], ensure_ascii=False))
            self.assertNotIn("::", r["reasons"][0]["detail"])

    def test_07_agrees_with_dockers_own_reading(self):
        """Random user texts: nothing Docker would run as UID zero, or resolve through a file of the image, is accepted."""
        def atoi(s):
            digits = s[1:] if s[:1] in ("+", "-") else s
            return int(s) if digits and all(c in "0123456789" for c in digits) else None

        def docker_user(spec):  # the older, more tolerant rule: signs accepted. None: refused by Docker, or a name of the image
            usr = spec.split(":")[0]
            if usr == "":
                return 0
            n = atoi(usr)
            return n if n is not None and 0 <= n <= SG3.MAX_ID else None
        rnd, seen = random.Random(11), {"pass": 0, "root": 0}
        for _ in range(60000):
            u = "".join(rnd.choice("0011:+- _rot9\u0660") for _ in range(rnd.randrange(0, 7)))
            uid, problem = docker_user(u), SG3.user_problem(u)
            if problem is None:
                seen["pass"] += 1
                self.assertTrue(uid, ascii(u))
            if uid == 0:
                seen["root"] += 1
                self.assertIsNotNone(problem, ascii(u))
        self.assertGreater(min(seen.values()), 1000)


# ------------------------------------------------------------------------------------------------ volumes
class Volumes(Base):
    def test_01_none_declared(self):
        for c in ({"User": "10001"}, {"User": "10001", "Volumes": None}, {"User": "10001", "Volumes": {}}):
            r = self.config(c)
            self.assertEqual((r["status"], r["evidence"]["volumes"]), ("pass", {}), r["reasons"])

    def test_02_any_declaration_refused(self):
        for v in ({"/data": {}}, {"/tmp": {}}, {"/": {}}, {"": {}}, {"data": {}}, {"/tmp/../opt": {}}, {"/data": None}, {"/data": {"x": 1}},
                  {"::error::x": {}}, {f"/v{i}": {} for i in range(300)}):
            r = self.config({"User": "10001", "Volumes": v})
            self.refused(r, "volumes_declared")
            self.assertEqual(r["reasons"][0]["detail"], f"{len(v)} declared: each one would be a writable folder")

    def test_03_other_types_refused(self):
        for v in ([], ["/data"], "", "/data", 0, 1, False, True):
            with self.subTest(repr(v)):
                self.refused(self.config({"User": "10001", "Volumes": v}), "volumes_invalid")

    def test_04_both_problems_are_reported(self):
        self.refused(self.config({"User": "0:0", "Volumes": {"/d": {}}}), "runs_as_root", "volumes_declared")


# ------------------------------------------------------------------------------------------------ absent or altered configuration
class Configuration(Base):
    OK = '"User":"10001","Cmd":["/app"]'

    def test_01_absent(self):
        for t in ('{"architecture":"amd64","os":"linux","rootfs":{"diff_ids":@IDS@}}', TOP % '"config":null', TOP % '"config":{}',
                  TOP % '"config":{"Env":["USER=10001"]}', TOP % '"container_config":{"User":"10001"}', TOP % '"User":"10001"'):
            with self.subTest(t[:80]):
                self.refused(self.raw(t), "runs_as_root")

    def test_02_a_second_spelling_or_a_repeated_key(self):
        """Go's reader takes `user` for `User` and lets the last one win; Python keeps them apart."""
        for c in ('{%s,"user":"0"}', '{"user":"0",%s}', '{%s,"USER":"0"}', '{%s,"User":"0"}', '{"User":"0",%s}', '{%s,"u\u017fer":"0"}', '{%s,"\\u0075ser":"0"}',
                  '{%s,"volumes":{"/d":{}}}', '{%s,"VOLUMES":{"/d":{}}}', '{%s,"volume\u017f":{"/d":{}}}', '{%s,"Volumes":{"/d":{}},"Volumes":{}}',
                  '{%s,"volumes":{}}'):
            with self.subTest(ascii(c)):
                self.refused(self.raw(TOP % ('"config":' + c % self.OK)), "archive_invalid")
        self.refused(self.raw(TOP % '"config":{"user":"10001"}'), "archive_invalid")
        for t in ('"config":{%s},"Config":{"User":"0"}', '"CONFIG":{"User":"0"},"config":{%s}', '"config":{"Volumes":{"/d":{}}},"config":{%s}',
                  '"config":{%s},"config":{}', '"Config":{%s}'):
            with self.subTest(t):
                self.refused(self.raw(TOP % (t % self.OK)), "archive_invalid")

    def test_03_the_same_words_elsewhere_are_not_a_problem(self):
        r = self.raw(TOP % ('"config":{%s,"Labels":{"user":"0","User":"0","volumes":"x","config":"y"},"Env":["USER=root"]},"history":[{"created_by":"USER 0"}]' % self.OK))
        self.assertEqual(r["status"], "pass", r["reasons"])

    def test_04_not_a_configuration(self):
        good = TOP % '"config":{"User":"10001"}'
        for t in ("[]", "null", '"x"', "1", "", "{", TOP % '"config":[]', TOP % '"config":"User"', TOP % '"config":0', TOP % '"config":false',
                  "\ufeff" + good, good.encode("utf-16"), good.encode("utf-16-le"), good.encode().replace(b"10001", b"10001\xff"), good + "x"):
            with self.subTest(repr(t)[:50]):
                self.refused(self.raw(t), "archive_invalid")

    def test_05_altered_after_the_build(self):
        """The bytes of the configuration are the image's identity: another user means another image."""
        iid = F.image_archive(self.archive, [LAYER], user="0")
        good = F.image_archive(self.archive, [LAYER], user="10001")
        self.assertNotEqual(iid, good)
        r = SG3.check("x", archive=self.archive, pol=F.policy(), expected_image_id=iid, expected_binaries={})
        self.refused(r, "identity_mismatch")
        ids = F.oci_archive(self.archive, [LAYER], user="10001")
        data = self.archive.read_bytes()
        self.assertEqual(data.count(b'"User": "10001"'), 1)
        self.archive.write_bytes(data.replace(b'"User": "10001"', b'"User": "00000"'))
        r = SG3.check("x", archive=self.archive, pol=F.policy(), expected_image_id=ids["top"], expected_binaries={})
        self.refused(r, "archive_invalid")

    def test_06_both_archive_formats(self):
        for u, code in (("0:0", "runs_as_root"), ("app", "user_not_proven")):
            ids = F.oci_archive(self.archive, [LAYER], user=u)
            self.refused(SG3.check("x", archive=self.archive, pol=F.policy(), expected_image_id=ids["top"], expected_binaries={}), code)

    def test_07_agrees_with_gos_own_reading(self):
        """Random configurations: when SG3 passes, a reader with Go's rules sees the same user and no volume."""
        def go_object(pairs):
            out = {}
            for k, v in pairs:
                k = k.replace("\u017f", "s").lower()
                out[k] = {**out[k], **v} if isinstance(v, dict) and isinstance(out.get(k), dict) else v  # Go fills the same value again
            return out
        rnd, passed = random.Random(5), 0
        for _ in range(8000):
            def obj(keys, value):
                return "{" + ",".join(f'"{rnd.choice(keys)}":{value()}' for _ in range(rnd.choice((1, 1, 1, 2, 3)))) + "}"
            inner = lambda: obj(["User", "User", "User", "User", "user", "u\u017fer", "Volumes", "volumes"], lambda: rnd.choice(  # noqa: E731
                ['"10001"', '"10001"', '"10001"', '"0"', "{}", "null", '{"/d":{}}'])) if rnd.random() < .97 else "null"
            text = obj(["config", "config", "config", "Config"], inner)
            try:
                cfg = SG3.parse_config(text.encode())
            except SG3.ArchiveError:
                continue
            c = cfg.get("config") or {}
            if SG3.user_problem(c.get("User")) or SG3.volumes_problem(c.get("Volumes")):
                continue
            passed += 1
            go = json.loads(text, object_pairs_hook=go_object)["config"]
            self.assertEqual((go["user"], go.get("volumes") or {}), (c["User"], {}), text)
        self.assertGreater(passed, 300)


# ------------------------------------------------------------------------------------------------ pipeline, and what stays as it was
class InThePipeline(unittest.TestCase):
    def setUp(self):
        self.fx = R0.Pipeline("setUp")
        self.fx.setUp()
        self.addCleanup(self.fx.doCleanups)
        self.addCleanup(self.fx.tearDown)

    def run_with(self, user="10001", volumes=None):
        real = F.oci_archive

        def archive(path, layers, **kw):
            dumps = json.dumps

            def with_volumes(o, **k):
                if isinstance(o, dict) and "rootfs" in o and volumes is not None:
                    o["config"]["Volumes"] = volumes
                return dumps(o, **k)
            with mock.patch.object(F.json, "dumps", with_volumes):
                return real(path, layers, user=user, **kw)
        tools = R0.FakeTools()
        with mock.patch.object(F, "oci_archive", archive), mock.patch.object(sys, "stderr", io.StringIO()):
            try:
                self.fx.run_bp(tools)
                return None, tools
            except BP.PipelineError as e:
                return e, tools

    def test_01_refused_before_any_scan_and_without_a_record(self):
        for kw, code in (({"user": "0:0"}, "runs_as_root"), ({"user": "app"}, "user_not_proven"), ({"user": ""}, "runs_as_root"),
                         ({"volumes": {"/data": {}}}, "volumes_declared")):
            with self.subTest(kw):
                e, tools = self.run_with(**kw)
                self.assertEqual(e.code, "stage_refused")
                self.assertIn(f"SG3 refused: {code}", str(e))
                self.assertNotIn("scan", [c[0] for c in tools.calls])
        self.assertIsNone(self.run_with()[0])

    def test_02_the_fixed_user_of_the_container_is_kept(self):
        """An additional defence: SG3 passing does not remove it."""
        self.assertEqual([f for f in CR.CONTAINER_FLAGS if f.startswith("--user")], ["--user=10001:10001"])
        self.assertEqual([f for f in CR.CONTAINER_FLAGS if "volume" in f or "mount" in f or f.startswith("-v")], [])

    def test_03_the_recipes_of_the_gate_declare_an_accepted_user_and_no_volume(self):
        for d in ("candidates/probe-b2/Dockerfile", "candidates/duckdb-d/Dockerfile"):
            lines = [x.split() for x in (ROOT / d).read_text().splitlines() if x.strip()]
            self.assertIsNone(SG3.user_problem([x[1] for x in lines if x[0].upper() == "USER"][-1]), d)
            self.assertNotIn("VOLUME", {x[0].upper() for x in lines})


if __name__ == "__main__":
    unittest.main()
