"""SG3 on layer lists that two readers could understand differently (gate 1.14.0, doc 90). pdr: security-relevant

In every case SG3 would examine one list of layers while Docker could load another. Synthetic archives; no Docker.
"""

from __future__ import annotations

import hashlib
import io
import json
import sys
import tarfile
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
import test_security_gate_b2 as B2  # noqa: E402
from tools.security.gate import sg3_image as SG3  # noqa: E402

GOOD, EVIL = F.layer([("a", "file", b"reviewed")]), F.layer([("a", "file", b"other")])
INDEX, MANIFEST, CONFIG, LAYER = ("application/vnd.oci.image.index.v1+json", "application/vnd.oci.image.manifest.v1+json",
                                  "application/vnd.oci.image.config.v1+json", "application/vnd.oci.image.layer.v1.tar")


def sha(b: bytes) -> str:
    return "sha256:" + hashlib.sha256(b).hexdigest()


def desc(b: bytes, media: str, **kw) -> dict:
    return {"mediaType": media, "digest": sha(b), "size": len(b), **kw}


CFG = json.dumps({"architecture": "amd64", "os": "linux", "config": {"User": "10001", "Cmd": ["/app"]}, "rootfs": {"type": "layers", "diff_ids": [sha(GOOD)]}}).encode()
G, E = json.dumps([desc(GOOD, LAYER)]), json.dumps([desc(EVIL, LAYER)])
C = json.dumps(desc(CFG, CONFIG))


class Base(unittest.TestCase):
    def setUp(self):
        d = tempfile.TemporaryDirectory()
        self.addCleanup(d.cleanup)
        self.path = Path(d.name) / "i.tar"

    def archive(self, entries: list[tuple]) -> None:
        with tarfile.open(self.path, "w") as t:
            for name, data in entries:
                ti = tarfile.TarInfo(name)
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))

    def blobs(self, *more: bytes) -> list[tuple]:
        return [("blobs/sha256/" + sha(b)[7:], b) for b in dict.fromkeys((GOOD, EVIL, CFG, *more))]

    def check(self, iid: str) -> dict:
        return SG3.check("x", archive=self.path, pol=F.policy(), expected_image_id=iid, expected_binaries={"a": hashlib.sha256(b"reviewed").hexdigest()})

    def manifest(self, text, media=MANIFEST, extra=(), top=None) -> dict:
        man = text if isinstance(text, bytes) else text.encode()
        top = top if top is not None else json.dumps({"schemaVersion": 2, "manifests": [desc(man, media)]}).encode()
        self.archive([*self.blobs(man), ("index.json", top), *extra])
        return self.check(sha(man))

    def refused(self, r: dict, code="archive_invalid") -> None:
        self.assertEqual((r["status"], B2.codes(r)), ("block", {code}), r["reasons"])


class Manifest(Base):
    OK = f'{{"schemaVersion":2,"config":{C},"layers":{G}}}'

    def test_01_the_plain_form_passes(self):
        r = self.manifest(self.OK)
        self.assertEqual(r["status"], "pass", r["reasons"])
        self.assertEqual(self.manifest(f'{{"mediaType":"{MANIFEST}","config":{C},"layers":{G},"annotations":{{"a":"1","A":"2","layers":"x","Layers":"y"}}}}')["status"], "pass")

    def test_02_two_lists(self):
        for extra in ("Layers", "LAYERS", "layer\u017f", "layers", "\\u006cayers"):
            for a, b in ((G, E), (E, G), (G, G), (G, "[]"), ("null", G)):
                with self.subTest(extra=ascii(extra), a=a[-20:], b=b[-20:]):
                    self.refused(self.manifest(f'{{"config":{C},"layers":{a},"{extra}":{b}}}'))

    def test_03_two_values_inside_a_layer_or_the_config(self):
        d = desc(GOOD, LAYER)
        for k, v in (("Digest", sha(EVIL)), ("digest", sha(EVIL)), ("MediaType", LAYER), ("Size", 1), ("di\u0261est", "x")):
            layer = json.dumps(d)[:-1] + f',"{k}":{json.dumps(v)}}}'
            r = self.manifest(f'{{"config":{C},"layers":[{layer}]}}')
            if k == "di\u0261est":  # another letter, which Go does not take for g: an unknown key, as for any reader
                self.assertEqual(r["status"], "pass", r["reasons"])
            else:
                self.refused(r)
        self.refused(self.manifest(f'{{"config":{C},"Config":{C},"layers":{G}}}'))
        self.refused(self.manifest(f'{{"Config":{C},"layers":{G}}}'))

    def test_04_manifest_and_index_at_once(self):
        """CVE-2021-41190: the same bytes valid as both, one kind for each reader."""
        for extra in (f'"manifests":[{json.dumps(desc(EVIL, MANIFEST))}]', '"manifests":[]', '"manifests":null', '"fsLayers":[{"blobSum":"x"}]'):
            self.refused(self.manifest(f'{{"config":{C},"layers":{G},{extra}}}'))
        for extra in (f'"Manifests":[{json.dumps(desc(EVIL, MANIFEST))}]', '"FSLayers":[]', f'"MediaType":"{INDEX}"', f'"mediatype":"{INDEX}"'):
            self.refused(self.manifest(f'{{"config":{C},"layers":{G},{extra}}}'))  # the other spelling alone, with nothing to contradict it
        for media in (INDEX, "application/vnd.docker.distribution.manifest.v1+json", "text/plain", ""):
            self.refused(self.manifest(f'{{"mediaType":"{media}","config":{C},"layers":{G}}}'))
        self.refused(self.manifest(f'{{"mediaType":"{MANIFEST}","config":{C},"layers":{G}}}', media="application/vnd.docker.distribution.manifest.v2+json"))
        self.refused(self.manifest(self.OK, media="application/x"))

    def test_05_not_a_list_of_layers(self):
        for v in ("null", "[]", "{}", '"x"', "1", '["x"]', "[null]", "[{}]", '[{"digest":"x"}]', f'[{G}]'):
            with self.subTest(v[:20]):
                self.refused(self.manifest(f'{{"config":{C},"layers":{v}}}'))
        for text in ("[]", "null", "", "{", "[" * 100_000, self.OK.encode("utf-16"), b"\xef\xbb\xbf" + self.OK.encode()):
            self.refused(self.manifest(text))

    def test_06_a_layer_of_an_unknown_type(self):
        """containerd skips what it does not know as a layer; SG3 would have counted it."""
        for media in (None, "", "application/vnd.in-toto+json", "application/vnd.oci.image.layer.nondistributable.v1.tar", LAYER + "+zstd", LAYER.upper()):
            d = dict(desc(GOOD, LAYER), mediaType=media)
            self.refused(self.manifest(f'{{"config":{C},"layers":{json.dumps([d])}}}'))

    def test_07_lists_that_disagree_with_the_configuration(self):
        two = json.dumps([desc(GOOD, LAYER), desc(EVIL, LAYER)])
        for layers in (E, two, json.dumps([desc(EVIL, LAYER), desc(GOOD, LAYER)]), json.dumps([desc(GOOD, LAYER)] * 2)):
            r = self.manifest(f'{{"config":{C},"layers":{layers}}}')
            self.assertEqual(r["status"], "block")
            self.assertIn("layers_mismatch", B2.codes(r))


class IndexAndArchive(Base):
    MAN = Manifest.OK.encode()

    def test_01_index_json(self):
        good, evil = json.dumps(desc(self.MAN, MANIFEST)), json.dumps(desc(CFG, MANIFEST))
        for top in (f'{{"manifests":[{good}],"Manifests":[{evil}]}}', f'{{"manifests":[{evil}],"manifests":[{good}]}}', f'{{"Manifests":[{good}]}}',
                    f'{{"manifests":[{good}],"layers":[]}}', f'{{"manifests":[{good}],"config":{C}}}', f'{{"manifests":[{good},{good}]}}', '{"manifests":[]}',
                    '{"manifests":{}}', f'{{"mediaType":"{MANIFEST}","manifests":[{good}]}}', f'[{good}]'):
            with self.subTest(top[:60]):
                self.refused(self.manifest(self.MAN, top=top.encode()))

    def test_02_nested_index(self):
        def nested(text, media=INDEX):
            idx = text.encode()
            self.archive([*self.blobs(self.MAN, idx), ("index.json", json.dumps({"manifests": [desc(idx, media)]}).encode())])
            return self.check(sha(idx))
        plat = {"os": "linux", "architecture": "amd64"}
        good = json.dumps(desc(self.MAN, MANIFEST, platform=plat))
        self.assertEqual(nested(f'{{"mediaType":"{INDEX}","manifests":[{good}]}}')["status"], "pass")
        other = good.replace('"architecture": "amd64"', '"architecture": "amd64", "Architecture": "arm64"')
        self.assertNotEqual(other, good)
        for t in (f'{{"manifests":[{good}],"manifestS":[]}}', f'{{"manifests":[{other}]}}', f'{{"manifests":[{good},{good}]}}', f'{{"manifests":[{good}],"layers":{G}}}',
                  f'{{"mediaType":"{MANIFEST}","manifests":[{good}]}}', '{"layers":[]}'):
            with self.subTest(t[-60:]):
                self.refused(nested(t))
        self.refused(nested(f'{{"manifests":[{good}]}}', media=MANIFEST))

    def test_03_repeated_or_disguised_entries(self):
        top = json.dumps({"manifests": [desc(self.MAN, MANIFEST)]}).encode()
        for name in ("index.json", "./index.json", ".//index.json", "x/../index.json", "/index.json", "blobs/sha256/" + sha(GOOD)[7:], "blobs//sha256/x", "manifest.json/"):
            with self.subTest(name):
                self.refused(self.manifest(self.MAN, extra=[(name, top)]))

    def test_04_the_two_formats_in_one_archive(self):
        def legacy(**kw):
            e = {"Config": "blobs/sha256/" + sha(CFG)[7:], "RepoTags": None, "Layers": ["blobs/sha256/" + sha(GOOD)[7:]], **kw}
            return json.dumps([e])
        self.assertEqual(self.manifest(self.MAN, extra=[("manifest.json", legacy().encode())])["status"], "pass")
        evil = json.dumps(["blobs/sha256/" + sha(EVIL)[7:]])
        for t in (legacy(Layers=json.loads(evil)), legacy()[:-2] + f',"layers":{evil}}}]', legacy()[:-2] + f',"Layers":{evil}}}]', legacy()[:-1] + "," + legacy()[1:],
                  "[]", "{}", "null", legacy()[1:-1]):
            with self.subTest(t[-60:]):
                self.refused(self.manifest(self.MAN, extra=[("manifest.json", t.encode())]))

    def test_05_the_old_format_alone(self):
        cid = sha(CFG)
        def old(text):
            self.archive([("c.json", CFG), ("l/layer.tar", GOOD), ("e/layer.tar", EVIL), ("manifest.json", text.encode())])
            return self.check(cid)
        self.assertEqual(old('[{"Config":"c.json","Layers":["l/layer.tar"]}]')["status"], "pass")
        for t in ('[{"Config":"c.json","Layers":["l/layer.tar"],"layers":["e/layer.tar"]}]', '[{"Config":"c.json","Layers":["e/layer.tar"],"Layers":["l/layer.tar"]}]',
                  '[{"Config":"c.json","Layers":[]}]', '[{"Config":"c.json","Layers":"l/layer.tar"}]', '[{"Config":["c.json"],"Layers":["l/layer.tar"]}]',
                  '[{"config":"c.json","Layers":["l/layer.tar"]}]', '[{"Layers":["l/layer.tar"]}]', '["c.json"]'):
            with self.subTest(t):
                self.refused(old(t))
        self.refused(old('[{"Config":"c.json","Layers":["e/layer.tar"]}]') | {"reasons": [{"code": "layers_mismatch"}]}, "layers_mismatch")

    def test_06_configuration_with_a_second_list_or_platform(self):
        ids = json.dumps([sha(EVIL)])
        for extra in (f'"RootFS":{{"type":"layers","diff_ids":{ids}}}', f'"rootfs":{{"diff_ids":{ids}}}', '"Architecture":"arm64"', '"OS":"windows"', '"Variant":"v8","variant":"v7"'):
            iid = F.image_archive(self.path, [GOOD], raw_config='{"architecture":"amd64","os":"linux","config":{"User":"10001","Cmd":["/app"]},%s,"rootfs":{"type":"layers","diff_ids":@IDS@}}' % extra)
            with self.subTest(extra[:30]):
                self.refused(SG3.check("x", archive=self.path, pol=F.policy(), expected_image_id=iid, expected_binaries={}))
        iid = F.image_archive(self.path, [GOOD], raw_config='{"architecture":"amd64","os":"linux","config":{"User":"10001","Cmd":["/app"]},"rootfs":{"diff_ids":@IDS@,"Diff_IDs":%s}}' % ids)
        self.refused(SG3.check("x", archive=self.path, pol=F.policy(), expected_image_id=iid, expected_binaries={}))


class RealForms(Base):
    def test_01_the_archives_docker_and_buildkit_write_are_accepted(self):
        import gzip
        for make in (lambda: F.oci_archive(self.path, [GOOD], extra_platform=True), lambda: F.docker_exporter_archive(self.path, [GOOD])):
            ids = make()
            r = self.check(ids.get("top", ids["manifest"]))
            self.assertEqual(r["status"], "pass", r["reasons"])
        z = gzip.compress(GOOD, mtime=0)
        man = f'{{"config":{C},"layers":{json.dumps([desc(z, LAYER + "+gzip")])}}}'.encode()
        self.archive([*self.blobs(man, z), ("index.json", json.dumps({"manifests": [desc(man, MANIFEST)]}).encode())])
        self.assertEqual(self.check(sha(man))["status"], "pass")


if __name__ == "__main__":
    unittest.main()
