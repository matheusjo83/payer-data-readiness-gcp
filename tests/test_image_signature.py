"""Signature and provenance of the probe base (doc 73), from the committed public documents. Offline. The cryptographic
tests need `cryptography`, which only CI installs (tools/requirements/crypto.txt): without it they are
skipped locally. CI installs it, and `tools/checks/check_crypto_tests.py` fails there if any of the four did not run and pass (doc 79)."""

from __future__ import annotations

import base64
import datetime as dt
import importlib.util
import json
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.security import verify_image_signature as V  # noqa: E402

AT = dt.datetime(2026, 12, 23, 14, 12, tzinfo=dt.UTC)
DOCS = V.load(V.DOCUMENTS)


class Documents(unittest.TestCase):
    def test_pins_are_those_of_the_recipe_and_no_layer_is_stored(self):
        self.assertIn("@" + V.INDEX, (ROOT / "candidates/probe-b2/Dockerfile").read_text())
        self.assertIn(V.MANIFEST, (ROOT / "tools/security/gate/policy.json").read_text())
        layers = {x["digest"] for x in json.loads(DOCS["reg/manifest.json"])["layers"]}
        import hashlib
        self.assertFalse(layers & {"sha256:" + hashlib.sha256(d).hexdigest() for d in DOCS.values()})
        for f in (ROOT / ".github/workflows").glob("*.yml"):
            self.assertNotIn("verify_image_signature", f.read_text())


@unittest.skipUnless(importlib.util.find_spec("cryptography"), "needs the cryptography package")
class Cryptographic(unittest.TestCase):
    def refused(self, change=None, at=AT, **const):
        docs = dict(DOCS)
        if change:
            before = dict(docs)
            change(docs)
            self.assertNotEqual(docs, before)
        with mock.patch.multiple(V, **const) if const else mock.patch.object(V, "MAX_BYTES", V.MAX_BYTES):
            with self.assertRaises(Exception):
                V.verify(docs, at)

    def test_01_signature_and_three_attestations_of_both_digests(self):
        got = V.verify(DOCS, AT)
        self.assertEqual([(g["digest"], g["what"]) for g in got], [(d, w) for d in (V.INDEX, V.MANIFEST) for w in ["signature", *V.PREDICATES]])
        self.assertTrue(all(g["run"].startswith("https://github.com/chainguard-images/images/actions/runs/") for g in got))

    def test_02_altered_documents(self):
        def sub(name, a, b):
            return lambda d: d.update({name: d[name].replace(a, b)})

        def payload(d):
            q = json.loads(d["reg/manifest.att.0"])
            q["payload"] = base64.b64encode(base64.b64decode(q["payload"]).replace(b"v1.5.22", b"v1.5.23")).decode()
            d["reg/manifest.att.0"] = json.dumps(q).encode()

        def fewer(d):
            m = json.loads(d["reg/index.att.json"])
            m["layers"].pop()
            d["reg/index.att.json"] = json.dumps(m).encode()
        for change in (sub("reg/index.sig.0", b"chainguard/python", b"chainguard/pythom"), payload, fewer,
                       lambda d: d.update({"reg/index.json": d["reg/index.json"] + b" "}),
                       lambda d: d.update({"reg/index.sig.json": d["reg/manifest.sig.json"], "reg/index.sig.0": d["reg/manifest.sig.0"]}),
                       sub("reg/index.sig.json", b'integratedTime\\":17', b'integratedTime\\":18'),
                       sub("tuf/trusted_root.json", b"{", b" {"), sub("tuf/cdn.1.root.json", b"{", b" {"),
                       sub("tuf/cdn.timestamp.json", b"2026-12", b"2027-12")):
            with self.subTest():
                self.refused(change)

    def test_03_another_signer_digest_or_an_expired_root(self):
        self.refused(IDENTITY=V.IDENTITY.replace("release", "other"))
        self.refused(CLAIMS=dict(V.CLAIMS, **{"1.5": "someone/images"}))
        self.refused(INDEX=V.MANIFEST)
        self.refused(MANIFEST="sha256:" + "0" * 64)
        self.refused(FIRST_ROOT="0" * 64)
        self.refused(at=dt.datetime(2040, 1, 1, tzinfo=dt.UTC))

    def test_04_each_binding_refuses_by_itself(self):
        """The log entry also covers the signature and the payload; here each check is reached alone."""
        tr = V.trusted_root(DOCS, AT)
        att = json.loads(DOCS["reg/manifest.att.json"])["layers"][0]
        with self.assertRaisesRegex(V.Refused, "attested digest"):
            V._one(tr, "att", att, DOCS["reg/manifest.att.0"], V.INDEX)
        # another valid signature value, with a log entry that agrees with it
        layer, other = (json.loads(DOCS[f"reg/{n}.sig.json"])["layers"][0] for n in ("manifest", "index"))
        wrong = other["annotations"]["dev.cosignproject.cosign/signature"]
        layer["annotations"]["dev.cosignproject.cosign/signature"] = wrong
        t, entry, index = V._log(tr, json.loads(layer["annotations"]["dev.sigstore.cosign/bundle"]))
        entry["spec"]["signature"]["content"] = wrong
        with mock.patch.object(V, "_log", return_value=(t, entry, index)), self.assertRaisesRegex(V.Refused, "invalid signature"):
            V._one(tr, "sig", layer, DOCS["reg/manifest.sig.0"], V.MANIFEST)
        arm = next(m["platform"] for m in json.loads(DOCS["reg/index.json"])["manifests"] if m["platform"]["architecture"] == "arm64")
        with mock.patch.object(V, "PLATFORM", arm), self.assertRaisesRegex(V.Refused, "names another manifest"):
            V.verify(DOCS, AT)


if __name__ == "__main__":
    unittest.main()
