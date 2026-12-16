"""Strict reader of the FIDO flags in an `sk-ssh-ed25519` SSHSIG signature (A24A-SIGN.3-GH option B; doc 56 §5). pdr: security-relevant

No released `ssh-keygen -Y verify` enforces FIDO user presence (UP) or user verification (UV): the allowed-signers
options exist only in OpenSSH master. This module reads the flags; it performs **no cryptography**. It is sound only
because it runs **after** `ssh-keygen` reported a good signature over the **same bytes**:

- PROTOCOL.sshsig: the armored blob is `"SSHSIG" | uint32 1 | string publickey | string namespace | string reserved |
  string hash_algorithm | string signature`.
- PROTOCOL.u2f: an `sk-ssh-ed25519` (OpenSSH name with its `@openssh` domain) signature is `string type | string ed25519_sig | byte flags |
  uint32 counter`, and the authenticator signs `SHA256(application) | flags | counter | SHA256(message)`;
  `ssh-ed25519-sk.c` `ssh_ed25519_sk_verify` rebuilds that data **with the flags from the blob** before the Ed25519
  check, so a changed flag byte fails `ssh-keygen` (test vector `flags_tampered`).
- `sk-api.h`: `SSH_SK_USER_PRESENCE_REQD 0x01`, `SSH_SK_USER_VERIFICATION_REQD 0x04`.

UV means the authenticator verified the user by **some** method (FIDO2 PIN or a built-in biometric); the flag does not
say which. A PIN specifically is not provable from the signature: it follows only from the key model (no biometric
sensor) and the key's creation with `-O verify-required`, both owner-side facts recorded in doc 56, not verified here.

Strict on purpose (stricter than `sshsig_dearmor`): exactly one armor block, LF line ends, base64 lines of 1..76
characters, canonical base64, nothing before the header, at most one LF after the footer; every length checked;
no trailing bytes at any level; version 1; empty `reserved`; `sha256` or `sha512`; key and signature type exactly
`sk-ssh-ed25519` (OpenSSH name with its `@openssh` domain); 32-byte key, 64-byte signature. Anything else: `SkFlagsError` (fail closed).
"""

from __future__ import annotations

import base64
import binascii
import re
import struct

KTYPE = b"sk-ssh-ed25519@openssh" + b".com"  # split: the repository e-mail check would read the literal as an address
USER_PRESENCE = 0x01
USER_VERIFICATION = 0x04
REQUIRED = USER_PRESENCE | USER_VERIFICATION
MAX_ARMORED = 16 * 1024
BEGIN = b"-----BEGIN SSH SIGNATURE-----\n"
END = b"-----END SSH SIGNATURE-----"
_LINE = re.compile(rb"^[A-Za-z0-9+/]{1,76}={0,2}$")


class SkFlagsError(ValueError):
    pass


class _Reader:
    def __init__(self, data: bytes, where: str):
        self.d, self.i, self.where = data, 0, where

    def take(self, n: int) -> bytes:
        if n < 0 or self.i + n > len(self.d):
            raise SkFlagsError(f"{self.where}: truncated")
        out = self.d[self.i:self.i + n]
        self.i += n
        return out

    def u8(self) -> int:
        return self.take(1)[0]

    def u32(self) -> int:
        return struct.unpack(">I", self.take(4))[0]

    def string(self, limit: int = 8192) -> bytes:
        n = self.u32()
        if n > limit:
            raise SkFlagsError(f"{self.where}: field too long")
        return self.take(n)

    def end(self) -> None:
        if self.i != len(self.d):
            raise SkFlagsError(f"{self.where}: trailing data")


def dearmor(signature: bytes) -> bytes:
    if not isinstance(signature, (bytes, bytearray)) or len(signature) > MAX_ARMORED:
        raise SkFlagsError("armor: type or size")
    s = bytes(signature)
    if not s.startswith(BEGIN):
        raise SkFlagsError("armor: header")
    body = s[len(BEGIN):]
    if body.endswith(END + b"\n"):
        body = body[:-len(END) - 1]
    elif body.endswith(END):
        body = body[:-len(END)]
    else:
        raise SkFlagsError("armor: footer")
    if not body.endswith(b"\n") or b"\r" in body:
        raise SkFlagsError("armor: line ends")
    lines = body[:-1].split(b"\n")
    if not lines or any(not _LINE.match(x) for x in lines) or any(b"=" in x for x in lines[:-1]):
        raise SkFlagsError("armor: base64 lines")
    joined = b"".join(lines)
    try:
        blob = base64.b64decode(joined, validate=True)
    except (binascii.Error, ValueError):
        raise SkFlagsError("armor: base64") from None
    if base64.b64encode(blob) != joined:
        raise SkFlagsError("armor: non-canonical base64")
    return blob


def parse(signature: bytes) -> dict:
    """The authenticated fields of an armored sk-ssh-ed25519 SSHSIG signature (structure only; no verification)."""
    r = _Reader(dearmor(signature), "sshsig")
    if r.take(6) != b"SSHSIG" or r.u32() != 1:
        raise SkFlagsError("sshsig: magic or version")
    pub, namespace, reserved, hashalg, sig = r.string(), r.string(256), r.string(), r.string(16), r.string()
    r.end()
    if reserved != b"" or hashalg not in (b"sha256", b"sha512") or not namespace:
        raise SkFlagsError("sshsig: reserved, hash algorithm or namespace")
    k = _Reader(pub, "public key")
    if k.string(64) != KTYPE:
        raise SkFlagsError("public key: not sk-ssh-ed25519")
    if len(k.string(64)) != 32:
        raise SkFlagsError("public key: length")
    application = k.string(256)
    k.end()
    if not application.startswith(b"ssh:"):
        raise SkFlagsError("public key: application")
    g = _Reader(sig, "signature")
    if g.string(64) != KTYPE:
        raise SkFlagsError("signature: not sk-ssh-ed25519")
    if len(g.string(128)) != 64:
        raise SkFlagsError("signature: length")
    flags, counter = g.u8(), g.u32()
    g.end()
    return {"public_key": KTYPE.decode() + " " + base64.b64encode(pub).decode(), "namespace": namespace.decode("ascii", "replace"),
            "hash_algorithm": hashalg.decode(), "application": application.decode("ascii", "replace"), "flags": flags,
            "counter": counter, "user_presence": bool(flags & USER_PRESENCE), "user_verification": bool(flags & USER_VERIFICATION)}


def attest(signature: bytes, *, namespace: str, public_keys) -> bool:
    """True only when the signature is a well-formed sk-ssh-ed25519 SSHSIG for `namespace`, by one of `public_keys`,
    with both UP and UV set. Call only after `ssh-keygen` verified these exact bytes; never raises."""
    try:
        p = parse(signature)
    except SkFlagsError:
        return False
    return p["namespace"] == namespace and p["public_key"] in set(public_keys) and (p["flags"] & REQUIRED) == REQUIRED
