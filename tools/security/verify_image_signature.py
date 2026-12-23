#!/usr/bin/env python3
"""Verify the signature and attestations of an image base from saved public documents (doc 73). pdr: security-relevant

    python3 tools/security/verify_image_signature.py [--documents FILE.tar.gz] [--at 2026-12-23T14:12:00Z]

Offline; pulls nothing. Reads the archive described in docs/evidence/probe-b2-base/README.md and checks, in order:

1. Sigstore's trust root: every TUF root signed by the threshold of the previous one and of itself, then timestamp,
   snapshot, targets and the hash of `trusted_root.json`. The first root is trusted by its SHA-256 (`FIRST_ROOT`).
2. The index and the platform manifest have the pinned digests, and the index names the manifest.
3. For each signature and attestation: certificate chain, certificate transparency, signer identity (`IDENTITY`),
   transparency-log entry over the same payload, signature and certificate, signature itself, and the subject digest.

A person runs it before a base is adopted; the gate and the workflows do not. It proves who published the digest and
that the statements are intact, not that their content is true or that the image is free of flaws. Needs `cryptography`.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import hashlib
import io
import json
import struct
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
DOCUMENTS = ROOT / "docs/evidence/probe-b2-base/signature-documents.tar.gz"
INDEX = "sha256:e4f5806c31dcca9ad007ed4a938c2631db164e0e8947a20e086607ca772c668f"
MANIFEST = "sha256:4bdbf00670dc1b4a4f1060149d8e098fd1ce06583686a89d17a58a43686a566a"
PLATFORM = {"architecture": "amd64", "os": "linux"}
FIRST_ROOT = "cd7549b15e7b4e660a89c950bca1bce262a524a5cf909952b66951b5c8667bc6"
IDENTITY = "https://github.com/chainguard-images/images/.github/workflows/release.yaml@refs/heads/main"
FULCIO = "1.3.6.1.4.1.57264."
CLAIMS = {"1.1": "https://token.actions.githubusercontent.com", "1.5": "chainguard-images/images", "1.6": "refs/heads/main",
          "1.11": "github-hosted", "1.22": "public"}
RAW_CLAIMS = {"1.1", "1.5", "1.6"}  # the older extensions hold plain text; the newer ones a DER string
PREDICATES = ["https://slsa.dev/provenance/v1", "https://apko.dev/image-configuration", "https://spdx.dev/Document"]
MAX_BYTES = 8 << 20


class Refused(Exception):
    pass


def need(ok, why: str) -> None:
    if not ok:
        raise Refused(why)


def b64(s: str) -> bytes:
    return base64.b64decode(s, validate=True)


def when(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def load(path: Path) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(path.read_bytes()), mode="r:gz") as t:
        for m in t:
            need(m.isreg() and m.size <= MAX_BYTES and m.name not in out, "archive member")
            out[m.name] = t.extractfile(m).read()
    return out


def canonical(o) -> str:
    """OLPC canonical JSON, what TUF signs."""
    if isinstance(o, dict):
        return "{" + ",".join(canonical(k) + ":" + canonical(o[k]) for k in sorted(o)) + "}"
    if isinstance(o, list):
        return "[" + ",".join(map(canonical, o)) + "]"
    if o is None or isinstance(o, (bool, int)):
        return json.dumps(o)
    return '"' + o.replace("\\", "\\\\").replace('"', '\\"') + '"'


def check_signature(key, sig: bytes, msg: bytes) -> None:
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import ec, ed25519
    try:
        if isinstance(key, ec.EllipticCurvePublicKey):
            key.verify(sig, msg, ec.ECDSA(hashes.SHA384() if key.curve.name == "secp384r1" else hashes.SHA256()))
        elif isinstance(key, ed25519.Ed25519PublicKey):
            key.verify(sig, msg)
        else:
            raise Refused("key type")
    except InvalidSignature:
        raise Refused("invalid signature") from None


# -- 1. trust root ----------------------------------------------------------------------------------
def _role(doc: dict, root: dict, role: str) -> None:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    r, good = root["roles"][role], set()
    for s in doc["signatures"]:
        if s["keyid"] in r["keyids"] and s["sig"]:
            pub = root["keys"][s["keyid"]]["keyval"]["public"]
            key = serialization.load_pem_public_key(pub.encode()) if "BEGIN" in pub else \
                ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), bytes.fromhex(pub))
            try:
                check_signature(key, bytes.fromhex(s["sig"]), canonical(doc["signed"]).encode())
            except Refused:
                continue
            good.add(pub)
    need(len(good) >= r["threshold"] > 0, f"TUF {role}: {len(good)} of {r['threshold']} signatures")


def trusted_root(docs: dict[str, bytes], at: dt.datetime) -> dict:
    get = lambda n: json.loads(docs[f"tuf/cdn.{n}"])  # noqa: E731
    need(hashlib.sha256(docs["tuf/cdn.1.root.json"]).hexdigest() == FIRST_ROOT, "first TUF root")
    last = max(int(n.split(".")[1]) for n in docs if n.endswith(".root.json"))
    root = get("1.root.json")
    _role(root, root["signed"], "root")
    for i in range(2, last + 1):
        new = get(f"{i}.root.json")
        need(new["signed"]["version"] == i, "TUF root version")
        _role(new, root["signed"], "root")
        _role(new, new["signed"], "root")
        root = new
    ts = get("timestamp.json")
    snap = get(f"{ts['signed']['meta']['snapshot.json']['version']}.snapshot.json")
    targets = get(f"{snap['signed']['meta']['targets.json']['version']}.targets.json")
    for doc, role in ((root, "root"), (ts, "timestamp"), (snap, "snapshot"), (targets, "targets")):
        _role(doc, root["signed"], role)
        need(doc["signed"]["_type"] == role and when(doc["signed"]["expires"]) > at, f"TUF {role}: expired or another type")
    raw = docs["tuf/trusted_root.json"]
    need(hashlib.sha256(raw).hexdigest() == targets["signed"]["targets"]["trusted_root.json"]["hashes"]["sha256"], "trusted root hash")
    return json.loads(raw)


def _valid(period: dict, t: dt.datetime) -> bool:
    return when(period["start"]) <= t and ("end" not in period or t <= when(period["end"]))


# -- 3. one signature -------------------------------------------------------------------------------
def _log(tr: dict, bundle: dict) -> tuple[dt.datetime, dict, int]:
    from cryptography.hazmat.primitives.serialization import load_der_public_key
    p = bundle["Payload"]
    msg = json.dumps({k: p[k] for k in ("body", "integratedTime", "logID", "logIndex")}, sort_keys=True, separators=(",", ":")).encode()
    t = dt.datetime.fromtimestamp(p["integratedTime"], dt.UTC)
    for log in tr["tlogs"]:
        if b64(log["logId"]["keyId"]).hex() == p["logID"] and _valid(log["publicKey"]["validFor"], t):
            check_signature(load_der_public_key(b64(log["publicKey"]["rawBytes"])), b64(bundle["SignedEntryTimestamp"]), msg)
            return t, json.loads(b64(p["body"])), p["logIndex"]
    raise Refused("unknown transparency log")


def _certificate(tr: dict, leaf, t: dt.datetime) -> dict:
    from cryptography import x509
    from cryptography.hazmat.primitives import serialization
    from cryptography.x509.oid import ExtendedKeyUsageOID
    issuer = None
    for ca in tr["certificateAuthorities"]:
        cs = [x509.load_der_x509_certificate(b64(c["rawBytes"])) for c in ca["certChain"]["certificates"]]
        if cs[0].subject != leaf.issuer or not _valid(ca["validFor"], t):
            continue
        path = [leaf, *cs]
        for c, i in zip(path, [*cs, cs[-1]]):
            c.verify_directly_issued_by(i)
            need(c.not_valid_before_utc <= t <= c.not_valid_after_utc, "certificate not valid at the time of the log entry")
        issuer = cs[0]
        break
    need(issuer is not None, "certificate authority")
    spki = issuer.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    tbs, seen = leaf.tbs_precertificate_bytes, 0
    for s in leaf.extensions.get_extension_for_class(x509.PrecertificateSignedCertificateTimestamps).value:
        for log in tr["ctlogs"]:
            if b64(log["logId"]["keyId"]) == s.log_id:
                ms = round(s.timestamp.replace(tzinfo=dt.UTC).timestamp() * 1000)
                check_signature(serialization.load_der_public_key(b64(log["publicKey"]["rawBytes"])), s.signature,
                                struct.pack(">BBQH", 0, 0, ms, 1) + hashlib.sha256(spki).digest() + len(tbs).to_bytes(3, "big") + tbs
                                + struct.pack(">H", len(s.extension_bytes)) + s.extension_bytes)
                seen += 1
    need(seen > 0, "certificate transparency")
    san = leaf.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
    need([x.value for x in san] == [IDENTITY], "signer identity")
    need(ExtendedKeyUsageOID.CODE_SIGNING in leaf.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value, "key usage")
    ext = {x.oid.dotted_string.removeprefix(FULCIO): x.value.value for x in leaf.extensions if x.oid.dotted_string.startswith(FULCIO)}
    claim = lambda k: (ext[k] if k in RAW_CLAIMS else ext[k][2:]).decode()  # noqa: E731
    for k, v in CLAIMS.items():
        need(claim(k) == v, f"signer claim {k}")
    return {"run": claim("1.21"), "commit": claim("1.13")}


def _one(tr: dict, kind: str, layer: dict, raw: bytes, digest: str) -> dict:
    from cryptography import x509
    need(hashlib.sha256(raw).hexdigest() == layer["digest"].removeprefix("sha256:"), "document digest")
    a = layer["annotations"]
    leaf = x509.load_pem_x509_certificate(a["dev.sigstore.cosign/certificate"].encode())
    t, entry, index = _log(tr, json.loads(a["dev.sigstore.cosign/bundle"]))
    who, spec = _certificate(tr, leaf, t), entry["spec"]
    if kind == "sig":
        what, sig, msg, p = "signature", b64(a["dev.cosignproject.cosign/signature"]), raw, json.loads(raw)["critical"]
        need(p["type"] == "cosign container image signature" and p["image"]["docker-manifest-digest"] == digest, "signed digest")
        need(entry["kind"] == "hashedrekord" and spec["data"]["hash"]["value"] == hashlib.sha256(raw).hexdigest()
             and b64(spec["signature"]["content"]) == sig, "log entry of another signature")
        logged = b64(spec["signature"]["publicKey"]["content"])
    else:
        env = json.loads(raw)
        body, kindof = b64(env["payload"]), env["payloadType"].encode()
        need(len(env["signatures"]) == 1 and kindof == b"application/vnd.in-toto+json", "envelope")
        sig, st = b64(env["signatures"][0]["sig"]), json.loads(body)
        msg = b"DSSEv1 %d %s %d %s" % (len(kindof), kindof, len(body), body)
        need([s["digest"] for s in st["subject"]] == [{"sha256": digest.removeprefix("sha256:")}], "attested digest")
        what = st["predicateType"]
        need(entry["kind"] == "dsse" and spec["payloadHash"]["value"] == hashlib.sha256(body).hexdigest()
             and [b64(s["signature"]) for s in spec["signatures"]] == [sig], "log entry of another attestation")
        logged = b64(spec["signatures"][0]["verifier"])
    need(x509.load_pem_x509_certificate(logged) == leaf, "log entry of another certificate")
    check_signature(leaf.public_key(), sig, msg)
    return {"what": what, "digest": digest, "logged_at": t.strftime("%Y-%m-%dT%H:%M:%SZ"), "log_index": index, **who}


def verify(docs: dict[str, bytes], at: dt.datetime) -> list[dict]:
    """Every verified statement; any failure raises."""
    tr, out = trusted_root(docs, at), []
    for name, digest in (("index", INDEX), ("manifest", MANIFEST)):
        need("sha256:" + hashlib.sha256(docs[f"reg/{name}.json"]).hexdigest() == digest, f"{name} digest")
    mine = [m["digest"] for m in json.loads(docs["reg/index.json"])["manifests"] if m["platform"] == PLATFORM]
    need(mine == [MANIFEST], "the index names another manifest for the platform")
    for name, digest in (("index", INDEX), ("manifest", MANIFEST)):
        got = [_one(tr, kind, layer, docs[f"reg/{name}.{kind}.{i}"], digest)
               for kind in ("sig", "att") for i, layer in enumerate(json.loads(docs[f"reg/{name}.{kind}.json"])["layers"])]
        need([g["what"] for g in got] == ["signature", *PREDICATES], f"{name}: statements missing or repeated")
        out += got
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--documents", type=Path, default=DOCUMENTS)
    ap.add_argument("--at", type=when, default=None, help="time for the expiry of the trust metadata (default: now)")
    a = ap.parse_args(argv)
    for r in verify(load(a.documents), a.at or dt.datetime.now(dt.UTC)):
        print(json.dumps(r, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())
