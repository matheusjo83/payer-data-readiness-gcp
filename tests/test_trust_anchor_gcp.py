"""The committed runner trust anchor `security/trust/gcp.json` (ADR 0019, modality `github-environment`; sequence 24
since verifier 1.17.0, doc 105).

Checks the committed bytes against the code that reads them on the runner: schema, modality, environment, approver,
policy pin (canonical digest of the committed policy), verifier pin (bundle digest and version) and runner
requirements; then loads the real bytes in temporary git repositories to show the rollback protections.
A change of the policy or of the verifier bundle fails here on purpose: the anchor must move to the next sequence,
listing the old pin as superseded (doc 62 §3). Temporary repositories only: no network, no GitHub call, no run.
"""

from __future__ import annotations

import datetime as dt
import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

import gate_fixtures as F  # noqa: E402
from test_security_gate_sign3gh import context, git  # noqa: E402
from tools.security.gate import IMPLEMENTATION_VERSION  # noqa: E402
from tools.security.gate import clock as C  # noqa: E402
from tools.security.gate import env_approval as EA  # noqa: E402
from tools.security.gate import policy as P  # noqa: E402
from tools.security.gate import runner_trust as RT  # noqa: E402
from tools.security.gate import trust as T  # noqa: E402
from tools.security.gate import verifier as V  # noqa: E402

ANCHOR = ROOT / RT.ANCHOR
POLICY = ROOT / "tools" / "security" / "gate" / "policy.json"
OWNER = {"login": "matheusjo83", "id": 139911423}
POLICY_1_3_0 = "f18f1eba07b037667a5113f87c739a8ea2f08a21d10d4339a664548dfe05d28e"  # pinned by sequence 1, superseded
POLICY_1_4_0 = "37a3632a87fdf09daa002dfa7ee8da59bd4e80ae180eb16c4739414ef1c81d14"  # pinned by sequence 2, superseded
POLICY_1_4_1 = "f4c1607163b8aed472cbe51cd1a0dd3d5e2fc74e67362e903a2ec5cfe3211628"  # pinned by sequence 3, superseded: the closed run window
POLICY_1_4_2 = "a69ba2e0b9878492097cb3d803c171433cd1b380728cdbfce050eba3d23bd84a"  # pinned by sequences 4 and 5, superseded
POLICY_1_5_0 = "e0dd75951144980e0a8ef7624115ee96f04b9f4f14c411e9215a6ee1a15e90ff"  # pinned by sequence 6, superseded
POLICY_1_5_1 = "4543ea88c7a722a49e2a928209755776c5ff9181dac857d89b2e556c74205658"  # pinned by sequence 7, superseded: the closed run window A
POLICY_1_5_2 = "27fde8116ea330758c9b1dbd8e4dc84249e94b3bf4b841574e176976fedac2af"  # pinned by sequence 8, superseded
POLICY_1_5_3 = "bb566e9fe57b5f5a82f10f0f4265b2e69fc88dba910decde63e2bfd6a8f9a8ad"  # pinned by sequence 9, superseded: the closed run window B
POLICY_1_5_4 = "ca8f4ebdf8fa994f43b8b87b97800a48f6dea82b1b1faa3732598192a6d82da4"  # pinned by sequences 10 to 14, superseded
POLICY_1_5_5 = "1588a7c3602dfc8e04eb57d7a322bfc10de5922abadd88284097e0b46b8edfa9"  # pinned by sequence 15, superseded: the closed run window C
POLICY_1_5_6 = "3a33f731247c17d062a8359ecd70fca37c85e960bfed128c7720570dfe5e563b"  # pinned by sequence 16, superseded: window C closed
POLICY_1_5_7 = "ac7f2a54defb65b5a0b54c05c10d3eb3ca615267fb669b64499c1cecac84b43b"  # pinned by sequence 17, superseded: the closed run window D
POLICY_1_5_8 = "c83a10ba5aac56c2fb450f8d4673b14010930709c65629d7febca5cad4f7c2be"
POLICY_1_5_9 = "6ff8007cb59f4e456650661fe785069f0538f4c1053a68c7711a31b20d800af2"
POLICY_1_5_10 = "972bb6fe3b20f78420a43ce6178e6f071bac3686d98c668a9f611597d09b36c9"  # pinned by sequence 22, superseded: the closed run window E
POLICY_1_5_11 = "0b24a3a08ecd78414ac7e3e84c443ae79c9ffe848dcec4fb6dddfc30a12ae0ff"
VERIFIER_1_9_0 = "cb00427fb8d35acc09a28193d7547a559c3d3e0ee48d467926dfa832f4229deb"  # pinned by sequences 1 to 4, superseded
VERIFIER_1_10_0 = "7951e120ef5426bb95cfa5e7a589b8bbf25aea76a93b2d52ad4697fbe276827d"  # pinned by sequences 5 to 10, superseded
VERIFIER_1_11_0 = "b7443a037acb5e96b13076edfd5868c4057557f08a3c5da3ff98dc1e26df8129"  # pinned by sequence 11, superseded
VERIFIER_1_12_0 = "88e72355a1126113fa4c67314b675871225c5baa95c6e86f1d01d20621490e57"  # pinned by sequence 12, superseded
VERIFIER_1_13_0 = "e2a5f36f42fcfc6c8a52e9c9d9ccd98fe30858862ae5a0da39731db8ca562439"  # pinned by sequence 13, superseded
RAW = ANCHOR.read_bytes()


def _cfg() -> dict:
    return json.loads(RAW)


def _v1_10(**changes) -> dict:
    """Sequences 5 to 10: verifier 1.10.0."""
    return dict(_cfg(), verifier_pin={"sha256": VERIFIER_1_10_0, "version": "1.10.0"}, superseded_verifiers=[VERIFIER_1_9_0], **changes)


def _old(**changes) -> dict:
    """An earlier anchor: the verifier those sequences pinned, with nothing superseded yet."""
    return dict(_cfg(), verifier_pin={"sha256": VERIFIER_1_9_0, "version": "1.9.0"}, superseded_verifiers=[], **changes)


def _bytes(cfg: dict) -> bytes:
    return (json.dumps(cfg, indent=2) + "\n").encode()


# sequence 1 as merged in PR #43 (f96e748): the start of the history the runner reads
SEQ1 = _bytes(_old(version="1.0.0", sequence=1, issued_at="2026-12-21T22:55:00Z", superseded_policies=[],
                   policy_pin={"sha256": POLICY_1_3_0, "valid_until": "2027-01-31T00:00:00Z"}))
# sequence 2 as merged in PR #45 (fff1f3c)
SEQ2 = _bytes(_old(version="1.1.0", sequence=2, issued_at="2026-12-21T23:17:00Z", superseded_policies=[POLICY_1_3_0],
                   policy_pin={"sha256": POLICY_1_4_0, "valid_until": "2027-01-31T00:00:00Z"}))
# sequence 3 as merged in PR #48 (61aa517)
SEQ3 = _bytes(_old(version="1.2.0", sequence=3, issued_at="2026-12-23T12:22:00Z",
                   superseded_policies=sorted([POLICY_1_3_0, POLICY_1_4_0]),
                   policy_pin={"sha256": POLICY_1_4_1, "valid_until": "2027-01-31T00:00:00Z"}))
# sequence 4 as merged in PR #52 (6146721)
SEQ4 = _bytes(_old(version="1.3.0", sequence=4, issued_at="2026-12-23T13:24:00Z",
                   superseded_policies=sorted([POLICY_1_3_0, POLICY_1_4_0, POLICY_1_4_1]),
                   policy_pin={"sha256": POLICY_1_4_2, "valid_until": "2027-01-31T00:00:00Z"}))
# sequence 5 as merged in PR #53 (8088d0e): this verifier, the previous policy
SEQ5 = _bytes(_v1_10(version="1.4.0", sequence=5, issued_at="2026-12-23T13:42:00Z",
                   superseded_policies=sorted([POLICY_1_3_0, POLICY_1_4_0, POLICY_1_4_1]),
                   policy_pin={"sha256": POLICY_1_4_2, "valid_until": "2027-01-31T00:00:00Z"}))
# sequence 6 as merged in PR #54 (cab065e): the inert policy of the new probe base
SEQ6 = _bytes(_v1_10(version="1.5.0", sequence=6, issued_at="2026-12-23T13:49:00Z",
                   superseded_policies=sorted([POLICY_1_3_0, POLICY_1_4_0, POLICY_1_4_1, POLICY_1_4_2]),
                   policy_pin={"sha256": POLICY_1_5_0, "valid_until": "2027-01-31T00:00:00Z"}))
# sequence 7 as merged in PR #56 (049391a): run window A
SEQ7 = _bytes(_v1_10(version="1.6.0", sequence=7, issued_at="2026-12-23T14:33:00Z",
                   superseded_policies=sorted([POLICY_1_3_0, POLICY_1_4_0, POLICY_1_4_1, POLICY_1_4_2, POLICY_1_5_0]),
                   policy_pin={"sha256": POLICY_1_5_1, "valid_until": "2027-01-31T00:00:00Z"}))
# sequence 8 as merged in PR #57 (062679d): run window A closed
SEQ8 = _bytes(_v1_10(version="1.7.0", sequence=8, issued_at="2026-12-23T14:42:00Z",
                   superseded_policies=sorted([POLICY_1_3_0, POLICY_1_4_0, POLICY_1_4_1, POLICY_1_4_2, POLICY_1_5_0, POLICY_1_5_1]),
                   policy_pin={"sha256": POLICY_1_5_2, "valid_until": "2027-01-31T00:00:00Z"}))
# sequence 9 as merged in PR #59 (f0a2ed4): run window B
SEQ9 = _bytes(_v1_10(version="1.8.0", sequence=9, issued_at="2026-12-23T15:06:00Z",
                   superseded_policies=sorted([POLICY_1_3_0, POLICY_1_4_0, POLICY_1_4_1, POLICY_1_4_2, POLICY_1_5_0, POLICY_1_5_1, POLICY_1_5_2]),
                   policy_pin={"sha256": POLICY_1_5_3, "valid_until": "2027-01-31T00:00:00Z"}))
# sequences 10 to 14: policy 1.5.4
WITH_1_5_4 = {"policy_pin": {"sha256": POLICY_1_5_4, "valid_until": "2027-01-31T00:00:00Z"},
              "superseded_policies": sorted([POLICY_1_3_0, POLICY_1_4_0, POLICY_1_4_1, POLICY_1_4_2, POLICY_1_5_0, POLICY_1_5_1, POLICY_1_5_2, POLICY_1_5_3])}
# sequence 10 as merged in PR #60 (aa28cfa): run window B closed
SEQ10 = _bytes(_v1_10(version="1.9.0", sequence=10, issued_at="2026-12-23T15:45:00Z", **WITH_1_5_4))
# sequence 11 as merged in PR #62 (3de9c7d): GATE-PIN, verifier 1.11.0
SEQ11 = _bytes(dict(_cfg(), **WITH_1_5_4, version="1.10.0", sequence=11, issued_at="2026-12-23T17:42:00Z",
                    verifier_pin={"sha256": VERIFIER_1_11_0, "version": "1.11.0"}, superseded_verifiers=[VERIFIER_1_10_0, VERIFIER_1_9_0]))
# sequence 12 as merged in PR #67 (b5979c4): refusal list and temporary area, verifier 1.12.0
SEQ12 = _bytes(dict(_cfg(), **WITH_1_5_4, version="1.11.0", sequence=12, issued_at="2026-12-23T19:06:00Z",
                    verifier_pin={"sha256": VERIFIER_1_12_0, "version": "1.12.0"},
                    superseded_verifiers=[VERIFIER_1_10_0, VERIFIER_1_11_0, VERIFIER_1_9_0]))
# sequence 13 as merged in PR #68 (670cfca): SG3 user and volumes, verifier 1.13.0
SEQ13 = _bytes(dict(_cfg(), **WITH_1_5_4, version="1.12.0", sequence=13, issued_at="2026-12-23T19:17:00Z",
                    verifier_pin={"sha256": VERIFIER_1_13_0, "version": "1.13.0"},
                    superseded_verifiers=[VERIFIER_1_10_0, VERIFIER_1_12_0, VERIFIER_1_11_0, VERIFIER_1_9_0]))
VERIFIER_1_14_0 = "36213249fe21d97f0fc1e57d57e10342f262038cc78e184c7e613fb97c14428d"
WITH_1_14_0 = {"verifier_pin": {"sha256": VERIFIER_1_14_0, "version": "1.14.0"},
               "superseded_verifiers": sorted([VERIFIER_1_9_0, VERIFIER_1_10_0, VERIFIER_1_11_0, VERIFIER_1_12_0, VERIFIER_1_13_0])}
# sequence 14 as merged in PR #69 (98005bc): container output, swap and layer lists, verifier 1.14.0
SEQ14 = _bytes(dict(_cfg(), **WITH_1_5_4, **WITH_1_14_0, version="1.13.0", sequence=14, issued_at="2026-12-23T19:28:00Z"))
# sequence 15 as merged in PR #71 (66df435): run window C
SEQ15 = _bytes(dict(_cfg(), **WITH_1_14_0, version="1.14.0", sequence=15, issued_at="2026-12-23T20:12:00Z",
                    policy_pin={"sha256": POLICY_1_5_5, "valid_until": "2027-01-31T00:00:00Z"},
                    superseded_policies=sorted([*WITH_1_5_4["superseded_policies"], POLICY_1_5_4])))
# sequence 16 as merged in PR #72 (05962c3): window C closed
SEQ16 = _bytes(dict(_cfg(), **WITH_1_14_0, version="1.15.0", sequence=16, issued_at="2026-12-23T21:02:00Z",
                    policy_pin={"sha256": POLICY_1_5_6, "valid_until": "2027-01-31T00:00:00Z"},
                    superseded_policies=sorted([*WITH_1_5_4["superseded_policies"], POLICY_1_5_4, POLICY_1_5_5])))
# sequence 17 as merged in PR #74 (070a449): run window D
SEQ17 = _bytes(dict(_cfg(), **WITH_1_14_0, version="1.16.0", sequence=17, issued_at="2026-12-23T21:24:00Z",
                    policy_pin={"sha256": POLICY_1_5_7, "valid_until": "2027-01-31T00:00:00Z"},
                    superseded_policies=sorted([*WITH_1_5_4["superseded_policies"], POLICY_1_5_4, POLICY_1_5_5, POLICY_1_5_6])))
# sequence 18 as merged in PR #75 (e431cd4): window D closed
WITH_1_5_8 = {"policy_pin": {"sha256": POLICY_1_5_8, "valid_until": "2027-01-31T00:00:00Z"},
              "superseded_policies": sorted([*WITH_1_5_4["superseded_policies"], POLICY_1_5_4, POLICY_1_5_5, POLICY_1_5_6, POLICY_1_5_7])}
SEQ18 = _bytes(dict(_cfg(), **WITH_1_14_0, **WITH_1_5_8, version="1.17.0", sequence=18, issued_at="2026-12-23T21:58:00Z"))
# sequence 19 as merged in PR #76 (33b8dbc): what the approver sees, bounded error sanitizer
VERIFIER_1_15_0 = "8089739da0f5f77318a0b2eac8b268b2ca8b740f5b2f49ce74ec2430efacebdb"
SEQ19 = _bytes(dict(_cfg(), **WITH_1_5_8, version="1.18.0", sequence=19, issued_at="2026-12-23T22:30:00Z", verifier_pin={"sha256": VERIFIER_1_15_0, "version": "1.15.0"},
                    superseded_verifiers=sorted([*WITH_1_14_0["superseded_verifiers"], VERIFIER_1_14_0])))
VERIFIER_1_16_0 = "081fc9f5b11bf95a48955ecb92438b7acaeeeea9869f67e61fd7b473950503a8"
WITH_1_16_0 = {"verifier_pin": {"sha256": VERIFIER_1_16_0, "version": "1.16.0"},
               "superseded_verifiers": sorted([*WITH_1_14_0["superseded_verifiers"], VERIFIER_1_14_0, VERIFIER_1_15_0])}
# sequence 20 as merged in PR #77 (d21476f): cuts that free no secret, health check off, hidden values, verifier 1.16.0
SEQ20 = _bytes(dict(_cfg(), **WITH_1_16_0, **WITH_1_5_8, version="1.19.0", sequence=20, issued_at="2026-12-24T09:59:00Z"))
# sequence 21 as merged in PR #79 (eb3c6e1): the recipe of probe version 4 authorized, nothing open
SEQ21 = _bytes(dict(_cfg(), **WITH_1_16_0, version="1.20.0", sequence=21, issued_at="2026-12-24T10:33:00Z",
                    policy_pin={"sha256": POLICY_1_5_9, "valid_until": "2027-01-31T00:00:00Z"},
                    superseded_policies=sorted([*WITH_1_5_8["superseded_policies"], POLICY_1_5_8])))
# sequence 22 as merged in PR #81 (71ddf7f): run window E
SEQ22 = _bytes(dict(_cfg(), **WITH_1_16_0, version="1.21.0", sequence=22, issued_at="2026-12-24T11:04:00Z",
                    policy_pin={"sha256": POLICY_1_5_10, "valid_until": "2027-01-31T00:00:00Z"},
                    superseded_policies=sorted([*WITH_1_5_8["superseded_policies"], POLICY_1_5_8, POLICY_1_5_9])))
# sequence 23 as merged in PR #82 (fac7079): window E closed
SEQ23 = _bytes(dict(_cfg(), **WITH_1_16_0, version="1.22.0", sequence=23, issued_at="2026-12-24T11:37:00Z"))


class CommittedAnchor(unittest.TestCase):
    def test_01_regular_bounded_file(self):
        self.assertTrue(ANCHOR.is_file() and not ANCHOR.is_symlink())
        self.assertLessEqual(len(RAW), T.MAX_BYTES)
        out = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-s", "--", RT.ANCHOR],
                             capture_output=True, text=True, check=True).stdout
        if out.strip():  # tracked: mode 100644, the blob the runner reads
            self.assertTrue(out.startswith("100644 "), out)

    def test_02_parses_as_runner_anchor_without_test_principals(self):
        cfg = RT.parse(RAW)
        self.assertEqual(cfg["schema"], RT.SCHEMA)
        self.assertEqual(cfg["identity"], "trust-pdr-gcp-runner")
        self.assertEqual((cfg["version"], cfg["sequence"], cfg["enabled"]), ("1.23.0", 24, True))
        self.assertEqual(cfg["modality"], "github-environment")
        self.assertEqual(cfg["environment"], EA.ENVIRONMENT)
        self.assertEqual(cfg["approvers"], [OWNER])
        self.assertEqual(cfg["signers"], [])
        self.assertEqual(cfg["revoked"], {"authorizations": [], "signer_keys": [], "images": []})
        self.assertEqual(cfg["runner"], {"os": "ubuntu-24.04", "ssh_min_version": "8.9"})
        self.assertLessEqual(C.parse_utc(cfg["issued_at"]), C.parse_utc("2026-12-31T23:59:59Z"))
        self.assertGreater(C.parse_utc(cfg["issued_at"]), C.parse_utc(json.loads(SEQ23)["issued_at"]))

    def test_03_policy_pin_is_the_committed_policy(self):
        pin = _cfg()["policy_pin"]
        digest = P.digest(json.loads(POLICY.read_bytes()))
        self.assertEqual(pin["sha256"], POLICY_1_5_11)
        self.assertEqual(digest, pin["sha256"],
                         "the policy changed: move the anchor to the next sequence and supersede the old pin")
        self.assertEqual(json.loads(POLICY.read_bytes())["version"], "1.5.11")
        self.assertEqual(pin["valid_until"], "2027-01-31T00:00:00Z")
        self.assertEqual(_cfg()["superseded_policies"], sorted([POLICY_1_3_0, POLICY_1_4_0, POLICY_1_4_1, POLICY_1_4_2, POLICY_1_5_0, POLICY_1_5_1, POLICY_1_5_2, POLICY_1_5_3, POLICY_1_5_4, POLICY_1_5_5, POLICY_1_5_6, POLICY_1_5_7, POLICY_1_5_8, POLICY_1_5_9, POLICY_1_5_10]))  # earlier pins, never valid again

    def test_04_verifier_pin_is_this_code(self):
        pin = _cfg()["verifier_pin"]
        self.assertEqual(pin, {"sha256": V.bundle_sha256(), "version": "1.17.0"})
        self.assertEqual(V.bundle_sha256(), pin["sha256"],
                         "the verifier bundle changed: move the anchor to the next sequence")
        self.assertEqual(IMPLEMENTATION_VERSION, pin["version"])
        self.assertEqual(_cfg()["superseded_verifiers"],
                         sorted([VERIFIER_1_9_0, VERIFIER_1_10_0, VERIFIER_1_11_0, VERIFIER_1_12_0, VERIFIER_1_13_0, VERIFIER_1_14_0, VERIFIER_1_15_0, VERIFIER_1_16_0]))  # never valid again

    def test_05_the_pinned_policy_is_inert(self):
        self.assertEqual(F.committed_state(P.validate(json.loads(POLICY.read_bytes()))), "inert")  # doc 103

    def test_06_history_on_this_checkout(self):
        committed = subprocess.run(["git", "-C", str(ROOT), "ls-tree", "HEAD", "--", RT.ANCHOR],
                                   capture_output=True, text=True, check=True).stdout.strip()
        if not committed:
            self.skipTest("anchor not yet committed in this checkout")
        head = git(ROOT, "rev-parse", "HEAD")
        if git(ROOT, "rev-parse", "--is-shallow-repository") == "true":
            with self.assertRaises(T.TrustError) as cm:  # CI clone: rollback cannot be checked, so it refuses
                RT.history_check(ROOT, head)
            self.assertEqual(cm.exception.code, "trust_history_incomplete")
            return
        seen = RT.history_check(ROOT, head)
        committed = json.loads(subprocess.run(["git", "-C", str(ROOT), "show", f"HEAD:{RT.ANCHOR}"],
                                              capture_output=True, check=True).stdout)
        self.assertEqual([s for _, s in seen], list(range(1, committed["sequence"] + 1)))  # 1, 2 (doc 64), 3 (doc 66), 4 (doc 70), 5 (doc 71), 6 (doc 72), 7 (doc 74), 8 (doc 75), 9 (doc 77), 10 (doc 78), 11 (doc 80), 12 (doc 86), 13 (doc 87), 14 (doc 90), 15 (doc 92), 16 (doc 93), 17 (doc 95), 18 (doc 96), 19 (doc 97), 20 (doc 98), 21 (doc 100), 22 (doc 102), 23 (doc 103), 24 (doc 105)
        if committed == _cfg():
            self.assertEqual(seen[-1][1], 24)


class RealAnchorOnRunner(unittest.TestCase):
    """The real bytes on a synthetic `main`, loaded as the runner loads them (no test principals)."""

    def setUp(self):
        self.repo = Path(tempfile.mkdtemp(prefix="pdr-anchor-gcp-"))
        self.addCleanup(shutil.rmtree, self.repo, True)
        git(self.repo, "init", "-q", "-b", "main")
        self.commit(SEQ1)
        self.commit(SEQ2)
        self.commit(SEQ3)
        self.commit(SEQ4)
        self.commit(SEQ5)
        self.commit(SEQ6)
        self.commit(SEQ7)
        self.commit(SEQ8)
        self.commit(SEQ9)
        self.commit(SEQ10)
        self.commit(SEQ11)
        self.commit(SEQ12)
        self.commit(SEQ13)
        self.commit(SEQ14)
        self.commit(SEQ15)
        self.commit(SEQ16)
        self.commit(SEQ17)
        self.commit(SEQ18)
        self.commit(SEQ19)
        self.commit(SEQ20)
        self.commit(SEQ21)
        self.commit(SEQ22)
        self.commit(SEQ23)
        self.commit(RAW)

    def commit(self, data: bytes | None) -> str:
        p = self.repo / RT.ANCHOR
        if data is None:
            git(self.repo, "rm", "-q", RT.ANCHOR)
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_bytes(data)
        git(self.repo, "add", "-A")
        git(self.repo, "commit", "-q", "-m", "anchor")
        return git(self.repo, "rev-parse", "HEAD")

    def load(self, repo: Path | None = None):
        repo = repo or self.repo
        work = Path(tempfile.mkdtemp(prefix="pdr-anchor-w-"))
        self.addCleanup(shutil.rmtree, work, True)
        return RT.load(repo, context(git(repo, "rev-parse", "HEAD")), work_root=str(work / "w"),
                       measure_fn=lambda p: "0" * 64, ssh_version_fn=lambda: "9.6")

    def code(self, repo: Path | None = None) -> str:
        with self.assertRaises(T.TrustError) as cm:
            self.load(repo)
        return cm.exception.code

    def test_01_loads_as_rollback_checked_environment_trust(self):
        t = self.load()
        self.assertTrue(t.rollback_checked)
        self.assertEqual((t.modality, t.environment, t.approvers), ("github-environment", "gcp-candidate", (OWNER,)))
        self.assertEqual(t["policy_pin"]["sha256"], POLICY_1_5_11)
        self.assertEqual(t["superseded_policies"], sorted([POLICY_1_3_0, POLICY_1_4_0, POLICY_1_4_1, POLICY_1_4_2, POLICY_1_5_0, POLICY_1_5_1, POLICY_1_5_2, POLICY_1_5_3, POLICY_1_5_4, POLICY_1_5_5, POLICY_1_5_6, POLICY_1_5_7, POLICY_1_5_8, POLICY_1_5_9, POLICY_1_5_10]))

    def test_02_next_sequence_accepted(self):
        cfg = _cfg()
        cfg.update(sequence=25, superseded_policies=sorted([POLICY_1_3_0, POLICY_1_4_0, POLICY_1_4_1, POLICY_1_4_2, POLICY_1_5_0, POLICY_1_5_1, POLICY_1_5_2, POLICY_1_5_3, POLICY_1_5_4, POLICY_1_5_5, POLICY_1_5_6, POLICY_1_5_7, POLICY_1_5_8, POLICY_1_5_9, POLICY_1_5_10, POLICY_1_5_11]),  # the trust code wants them sorted
                   policy_pin={"sha256": "a" * 64, "valid_until": "2027-01-31T00:00:00Z"})
        self.commit(_bytes(cfg))
        self.assertEqual(self.load()["sequence"], 25)

    def test_03_same_or_older_sequence_refused(self):
        cfg = _cfg()
        cfg["issued_at"] = "2026-12-31T23:59:00Z"  # other content, same sequence 24
        self.commit(_bytes(cfg))
        self.assertEqual(self.code(), "trust_rollback")

    def test_04_revert_to_an_earlier_sequence_refused(self):
        for old in (SEQ23, SEQ22, SEQ21, SEQ20, SEQ19, SEQ18, SEQ17, SEQ16, SEQ15, SEQ14, SEQ13, SEQ12, SEQ11, SEQ10, SEQ9, SEQ8, SEQ7, SEQ6, SEQ5, SEQ4, SEQ3, SEQ2, SEQ1):  # back to policy 1.5.8, verifier 1.15.0, 1.14.0, run window D, policy 1.5.6, run window C, policy 1.5.4, verifier 1.13.0, 1.12.0, 1.11.0, 1.10.0 (no GATE-PIN), run window B (1.5.3), the closed window (1.5.2), run window A (1.5.1), policy 1.5.0, 1.4.2, verifier 1.9.0, the run window (1.4.1), 1.4.0 or 1.3.0
            self.commit(old)
            self.assertEqual(self.code(), "trust_rollback")

    def test_05_deletion_refused(self):
        self.commit(None)
        self.assertEqual(self.code(), "trust_root_not_configured")
        self.commit(_bytes(dict(_cfg(), sequence=25)))  # re-added, even with a higher sequence
        self.assertEqual(self.code(), "trust_rollback")

    def test_06_identity_change_refused(self):
        cfg = _cfg()
        cfg.update(identity="trust-other", sequence=25)
        self.commit(_bytes(cfg))
        self.assertEqual(self.code(), "trust_rollback")

    def test_07_working_tree_tamper_refused(self):
        cfg = _cfg()
        cfg["approvers"] = [{"login": "someone-else", "id": 7}]
        (self.repo / RT.ANCHOR).write_bytes(_bytes(cfg))
        self.assertEqual(self.code(), "trust_anchor_tampered")

    def test_08_second_modality_refused(self):
        cfg = _cfg()
        cfg.update(sequence=25, signers=[{"principal": "owner@example.org", "public_key": "x", "valid_after":
                                         "2026-12-21T00:00:00Z", "valid_before": "2027-01-31T00:00:00Z"}])
        self.commit(_bytes(cfg))
        self.assertEqual(self.code(), "modality_mismatch")

    def test_09_shallow_clone_refused(self):
        self.commit(_bytes(dict(_cfg(), sequence=25)))
        shallow = Path(tempfile.mkdtemp(prefix="pdr-anchor-shallow-"))
        self.addCleanup(shutil.rmtree, shallow, True)
        subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{self.repo}", str(shallow / "c")],
                       check=True, capture_output=True)
        self.assertEqual(self.code(shallow / "c"), "trust_history_incomplete")

    def test_10_disabled_anchor_refused(self):
        self.commit(_bytes(dict(_cfg(), sequence=25, enabled=False)))
        self.assertEqual(self.code(), "trust_config_disabled")

    def test_11_policy_pin_expires(self):
        until = C.parse_utc(_cfg()["policy_pin"]["valid_until"])
        self.assertEqual(until, dt.datetime(2027, 1, 31, tzinfo=dt.timezone.utc))


if __name__ == "__main__":
    unittest.main()
