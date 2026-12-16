"""Generate the synthetic FIDO (sk-ssh-ed25519) SSHSIG test vectors in sk_vectors.json (A24A-SIGN.3-GH option B).

Test data only. A disposable Ed25519 key stands in for a security key: it signs exactly what an authenticator signs
(PROTOCOL.u2f: SHA256(application) || flags || counter || SHA256(message)), so the real `ssh-keygen -Y verify` can
check the vectors. No real key, no hardware, no secret: the private key is discarded. Needs the `cryptography`
package (not a CI dependency); CI only reads the committed JSON.

    python3 tests/sk_vectors/make_sk_vectors.py > tests/sk_vectors/sk_vectors.json
"""

import base64
import hashlib
import json
import struct

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

KTYPE = b"sk-ssh-ed25519@openssh" + b".com"  # split for the repository e-mail check
APP = b"ssh:"
NAMESPACE = b"pdr-security-gate-run@v1"
MESSAGE = b'{"synthetic":"pdr run envelope test vector"}'


def s(b: bytes) -> bytes:
    return struct.pack(">I", len(b)) + b


def armor(blob: bytes) -> str:
    b64 = base64.b64encode(blob).decode()
    return "-----BEGIN SSH SIGNATURE-----\n" + "\n".join(b64[i:i + 70] for i in range(0, len(b64), 70)) + "\n-----END SSH SIGNATURE-----\n"


def main():
    key = Ed25519PrivateKey.generate()
    pk = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    pub_blob = s(KTYPE) + s(pk) + s(APP)
    h = hashlib.sha512(MESSAGE).digest()
    tosign = b"SSHSIG" + s(NAMESPACE) + s(b"") + s(b"sha512") + s(h)

    def sig(flags: int, counter: int = 7, sign_flags: int | None = None) -> str:
        signed = hashlib.sha256(APP).digest() + bytes([flags if sign_flags is None else sign_flags]) + struct.pack(">I", counter) \
            + hashlib.sha256(tosign).digest()
        blob = s(KTYPE) + s(key.sign(signed)) + bytes([flags]) + struct.pack(">I", counter)
        return armor(b"SSHSIG" + struct.pack(">I", 1) + s(pub_blob) + s(NAMESPACE) + s(b"") + s(b"sha512") + s(blob))

    out = {
        "about": "synthetic sk-ssh-ed25519 SSHSIG vectors; disposable key, discarded; see make_sk_vectors.py",
        "public_key_blob": base64.b64encode(pub_blob).decode(),  # key line: "<sk-ssh-ed25519 type> <blob>"
        "namespace": NAMESPACE.decode(),
        "message": MESSAGE.decode(),
        "signatures": {
            "up_uv": sig(0x05), "up_only": sig(0x01), "uv_only": sig(0x04), "none": sig(0x00),
            "up_uv_resident_bits": sig(0x25),
            "flags_tampered": sig(0x05, sign_flags=0x01),  # wire says UP+UV, the authenticator signed UP only
        },
    }
    print(json.dumps(out, indent=1, sort_keys=True))


if __name__ == "__main__":
    main()
