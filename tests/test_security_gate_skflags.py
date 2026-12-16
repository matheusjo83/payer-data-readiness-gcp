"""A24A-SIGN.3-GH option B (doc 56 §5): strict reader of the FIDO flags of sk-ssh-ed25519 SSHSIG signatures.

Synthetic vectors (tests/sk_vectors/sk_vectors.json, disposable key, see make_sk_vectors.py) are verified by the real
system `ssh-keygen`; the reader is checked against tampering, truncation, unexpected formats and missing flags.
No hardware, no real key, no network.
"""

from __future__ import annotations

import base64
import json
import struct
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
import sign_fixtures as S  # noqa: E402
from tools.security.gate import sk_flags as SK  # noqa: E402
from tools.security.gate import trust as T  # noqa: E402

V = json.loads((ROOT / "tests" / "sk_vectors" / "sk_vectors.json").read_text())
V["public_key"] = SK.KTYPE.decode() + " " + V["public_key_blob"]
SIGS = {k: v.encode() for k, v in V["signatures"].items()}
MSG = V["message"].encode()
NS = V["namespace"]


def s(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def armor(blob: bytes, width: int = 70) -> bytes:
    b64 = base64.b64encode(blob)
    return SK.BEGIN + b"\n".join(b64[i:i + width] for i in range(0, len(b64), width)) + b"\n" + SK.END + b"\n"


def fields(sig: bytes) -> dict:
    """The SSHSIG fields of a vector, to rebuild variants."""
    r = SK._Reader(SK.dearmor(sig), "t")
    r.take(6)
    r.u32()
    pub, ns, res, h, inner = r.string(), r.string(), r.string(), r.string(), r.string()
    return {"pub": pub, "ns": ns, "res": res, "h": h, "sig": inner}


def build(f: dict, *, magic=b"SSHSIG", version=1, tail=b"") -> bytes:
    return armor(magic + struct.pack(">I", version) + s(f["pub"]) + s(f["ns"]) + s(f["res"]) + s(f["h"]) + s(f["sig"]) + tail)


class Reader(unittest.TestCase):
    def test_01_flags_read_from_valid_vectors(self):
        want = {"up_uv": 0x05, "up_only": 0x01, "uv_only": 0x04, "none": 0x00, "up_uv_resident_bits": 0x25}
        for k, flags in want.items():
            with self.subTest(k):
                p = SK.parse(SIGS[k])
                self.assertEqual(p["flags"], flags)
                self.assertEqual(p["namespace"], NS)
                self.assertEqual(p["public_key"], V["public_key"])
                self.assertEqual(p["counter"], 7)

    def test_02_attest_requires_both_up_and_uv(self):
        keys = [V["public_key"]]
        self.assertTrue(SK.attest(SIGS["up_uv"], namespace=NS, public_keys=keys))
        self.assertTrue(SK.attest(SIGS["up_uv_resident_bits"], namespace=NS, public_keys=keys))
        for k in ("up_only", "uv_only", "none"):
            with self.subTest(k):
                self.assertFalse(SK.attest(SIGS[k], namespace=NS, public_keys=keys))

    def test_03_attest_binds_namespace_and_signer(self):
        self.assertFalse(SK.attest(SIGS["up_uv"], namespace="pdr-security-gate-authorization@v1", public_keys=[V["public_key"]]))
        self.assertFalse(SK.attest(SIGS["up_uv"], namespace=NS, public_keys=[]))

    def test_04_every_truncation_refused(self):
        blob = SK.dearmor(SIGS["up_uv"])
        for n in range(len(blob)):
            with self.subTest(n):
                with self.assertRaises(SK.SkFlagsError):
                    SK.parse(armor(blob[:n]))
        for n in range(1, len(SIGS["up_uv"]) - 1):
            with self.assertRaises(SK.SkFlagsError):
                SK.parse(SIGS["up_uv"][:n])

    def test_05_trailing_data_refused_at_every_level(self):
        f = fields(SIGS["up_uv"])
        cases = {"sshsig": build(f, tail=b"\0"), "public key": build(dict(f, pub=f["pub"] + b"\0")),
                 "signature": build(dict(f, sig=f["sig"] + b"\0"))}
        for k, v in cases.items():
            with self.subTest(k), self.assertRaises(SK.SkFlagsError):
                SK.parse(v)
        self.assertEqual(SK.parse(build(f))["flags"], 5)  # the rebuild itself is valid

    def test_06_unexpected_formats_refused(self):
        f = fields(SIGS["up_uv"])
        sig_r = SK._Reader(f["sig"], "t")
        st, inner, flags, ctr = sig_r.string(), sig_r.string(), sig_r.u8(), sig_r.u32()
        pub_r = SK._Reader(f["pub"], "t")
        pt, pk, app = pub_r.string(), pub_r.string(), pub_r.string()
        cases = {
            "magic": build(f, magic=b"SSHSIH"), "version 2": build(f, version=2), "reserved": build(dict(f, res=b"x")),
            "hash md5": build(dict(f, h=b"md5")), "empty namespace": build(dict(f, ns=b"")),
            "key type software": build(dict(f, pub=s(b"ssh-ed25519") + s(pk))),
            "key type ecdsa-sk": build(dict(f, pub=s(b"sk-ecdsa-sha2-nistp256@openssh" + b".com") + s(pk) + s(app))),
            "key length": build(dict(f, pub=s(pt) + s(pk[:31]) + s(app))),
            "application": build(dict(f, pub=s(pt) + s(pk) + s(b"web:x"))),
            "sig type webauthn": build(dict(f, sig=s(b"webauthn-sk-ecdsa-sha2-nistp256@openssh" + b".com") + s(inner) + bytes([flags]) + struct.pack(">I", ctr))),
            "sig length": build(dict(f, sig=s(st) + s(inner[:63]) + bytes([flags]) + struct.pack(">I", ctr))),
            "huge length field": build(dict(f, sig=struct.pack(">I", 0xFFFFFFF0) + st)),
            "crlf": SIGS["up_uv"].replace(b"\n", b"\r\n"),
            "text before": b"x" + SIGS["up_uv"],
            "text after": SIGS["up_uv"] + b"trailing\n",
            "two blocks": SIGS["up_uv"] + SIGS["up_uv"],
            "long line": armor(SK.dearmor(SIGS["up_uv"]), width=80),
            "bad char": SIGS["up_uv"].replace(b"A", b"*", 1),
            "not bytes": "text",
            "oversized": SK.BEGIN + b"A" * SK.MAX_ARMORED + b"\n" + SK.END,
        }
        b64 = base64.b64encode(SK.dearmor(SIGS["up_uv"]))
        if b64.endswith(b"="):  # non-canonical padding bits
            last = b64.rstrip(b"=")
            alt = last[:-1] + bytes([b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"[
                (b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/".index(last[-1:]) | 1)]]) + b64[len(last):]
            if alt != b64:
                cases["non-canonical base64"] = SK.BEGIN + alt + b"\n" + SK.END + b"\n"
        for k, v in cases.items():
            with self.subTest(k):
                with self.assertRaises(SK.SkFlagsError):
                    SK.parse(v)
                self.assertFalse(SK.attest(v, namespace=NS, public_keys=[V["public_key"]]))

    def test_06b_non_canonical_base64_refused(self):
        self.assertEqual(SK.dearmor(SK.BEGIN + b"eA==\n" + SK.END), b"x")
        with self.assertRaises(SK.SkFlagsError):
            SK.dearmor(SK.BEGIN + b"eB==\n" + SK.END)  # same byte, non-zero padding bits

    def test_07_software_key_signature_is_not_attested(self):
        keys = S.Keys()
        self.addCleanup(keys.cleanup)
        keys.make("owner")
        sig = keys.sign("owner", MSG, NS)
        with self.assertRaises(SK.SkFlagsError):
            SK.parse(sig)
        self.assertFalse(SK.attest(sig, namespace=NS, public_keys=[keys.pub["owner"]]))


class EndToEnd(unittest.TestCase):
    """Real ssh-keygen first, then the reader on the same bytes (trust.verify_signature, runner mode)."""

    def setUp(self):
        self.keys = S.Keys()
        self.addCleanup(self.keys.cleanup)
        self.keys.make("owner")
        cfg = S.trust_dict(self.keys, S.enabled_policy())
        cfg["signers"][0]["public_key"] = V["public_key"]
        cfg["ssh_keygen"] = {"path": T.SYSTEM_SSH_KEYGEN, "sha256": S.SSH_KEYGEN_SHA, "version": "10.2"}
        self.trust = T.Trust(cfg=cfg, sha256="0" * 64, mode="runner", rollback_checked=True)

    def verify(self, sig, *, trust=None, namespace=NS, runner=subprocess.run):
        return T.verify_signature(MSG, sig, principal=S.OWNER, trust=trust or self.trust, namespace=namespace,
                                  at=F.NOW.strftime("%Y-%m-%dT%H:%M:%SZ"), runner=runner)

    def test_01_up_and_uv_pass(self):
        self.assertTrue(self.verify(SIGS["up_uv"]))

    def test_02_missing_flag_refused_after_a_good_signature(self):
        for k in ("up_only", "uv_only", "none"):
            with self.subTest(k), self.assertRaises(T.TrustError) as cm:
                self.verify(SIGS[k])
            self.assertEqual(cm.exception.code, "user_presence_not_attested")

    def test_03_flag_tampering_fails_in_ssh_keygen(self):
        self.assertEqual(SK.parse(SIGS["flags_tampered"])["flags"], 0x05)  # the reader alone would accept it
        self.assertFalse(self.verify(SIGS["flags_tampered"]))  # ssh-keygen refuses: flags are signed

    def test_04_wrong_namespace_fails(self):
        self.assertFalse(self.verify(SIGS["up_uv"], namespace="pdr-security-gate-authorization@v1"))

    def test_05_reader_sees_exactly_the_bytes_given_to_ssh_keygen(self):
        seen = {}

        def runner(argv, **kw):
            seen["file"] = Path(argv[argv.index("-s") + 1]).read_bytes()
            return subprocess.run(argv, **kw)
        real = SK.attest

        def spy(sig, **kw):
            seen["attest"] = sig
            return real(sig, **kw)
        with mock.patch.object(SK, "attest", spy):
            self.assertTrue(self.verify(bytearray(SIGS["up_uv"]), runner=runner))
        self.assertEqual(seen["file"], seen["attest"])
        self.assertEqual(seen["file"], SIGS["up_uv"])

    def test_06_reader_never_runs_before_or_without_a_good_signature(self):
        with mock.patch.object(SK, "attest", side_effect=AssertionError("called")):
            self.assertFalse(self.verify(SIGS["flags_tampered"]))

    def test_07_revoked_signer_refused(self):
        cfg = dict(self.trust.cfg, revoked=dict(self.trust.cfg["revoked"], signer_keys=[V["public_key"]]))
        t = T.Trust(cfg=cfg, sha256="0" * 64, mode="runner", rollback_checked=True)
        self.assertFalse(self.verify(SIGS["up_uv"], trust=t))


if __name__ == "__main__":
    unittest.main()
