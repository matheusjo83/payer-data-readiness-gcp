"""SG0: acquisition and integrity of an external artifact, before anything uses it. pdr: security-relevant

Inputs: one entry of an acquisition lock (`pdr.acquisition-lock/1.0`) and the local file already
fetched by a download-only step (SG0 never downloads and never executes). Checks: declared type known to
the policy; HTTPS origin under the policy's allowed prefixes; file present, size and SHA-256 equal to
the lock; not a blocked artifact; version, platform and embedded metadata consistent (DuckDB extension
footer read as bytes); licence present; provenance fields present; authenticity level at least the
policy minimum.

Integrity (hash equality) and authenticity are reported separately. A SHA-256 proves the bytes equal
the lock; it says who produced them only when the hash itself comes from a trusted source:
- `signature_verified`: a publisher signature was verified (no verifier is implemented here, so a lock
  can only claim it with a verification record; this gate does not accept the claim alone);
- `pinned_in_trusted_lock`: the lock was read from the trusted commit and the hash was recorded from
  the official origin over HTTPS (trust on first use, reviewed through the protected branch);
- `unverified`: anything else (lock from the working tree, hash from the same unauthenticated source).
"""

from __future__ import annotations

import hashlib
from pathlib import Path

from tools.security.gate import policy as P
from tools.security.gate.contract import fail_closed, reason, result

LOCK_SCHEMA = "pdr.acquisition-lock/1.0"
_HASH_SOURCES = ("official-origin-https", "publisher-signature", "same-origin-unauthenticated")


def sha256_file(path: Path, limit: int) -> tuple[str, int]:
    h, n = hashlib.sha256(), 0
    with open(path, "rb") as f:
        while chunk := f.read(1 << 20):
            n += len(chunk)
            if n > limit:
                raise ValueError("file larger than the policy limit")
            h.update(chunk)
    return h.hexdigest(), n


def duckdb_footer(path: Path) -> dict | None:
    """Metadata block of a DuckDB extension (8 fields of 32 bytes before the 256-byte signature)."""
    size = path.stat().st_size
    if size < 512:
        return None
    with open(path, "rb") as f:
        f.seek(size - 512)
        meta = f.read(256)
    fields = [meta[i * 32:(i + 1) * 32].rstrip(b"\0").decode("ascii", "replace") for i in range(8)]
    return {"abi": fields[3], "extension_version": fields[4], "duckdb_version": fields[5], "platform": fields[6], "magic": fields[7]}


def authenticity(entry: dict, lock_trusted: bool) -> str:
    sig = entry.get("signature") or {}
    if sig.get("verified") is True and sig.get("verification_record"):
        return "signature_verified"
    if lock_trusted and (entry.get("provenance") or {}).get("hash_source") == "official-origin-https":
        return "pinned_in_trusted_lock"
    return "unverified"


@fail_closed("SG0")
def check(subject: str, *, entry: dict, file: Path, pol: dict, lock_trusted: bool) -> dict:
    p = pol["policy"]
    rs: list[dict] = []
    ev: dict = {"name": entry.get("name"), "type": entry.get("type"), "lock_trusted": lock_trusted}
    t = p["artifact_types"].get(entry.get("type") or "")
    if t is None:
        return result("SG0", subject, reasons=[reason("type_unknown", str(entry.get("type")))], evidence=ev, policy=p)
    url = str(entry.get("url") or "")
    if not url.startswith("https://") or not any(url.startswith(o) for o in t["origins"]):
        rs.append(reason("origin_not_authorized"))
    for k in ("name", "version", "platform", "sha256", "license"):
        if not str(entry.get(k) or "").strip():
            rs.append(reason("lock_field_missing", k))
    prov = entry.get("provenance") or {}
    if not prov.get("source") or prov.get("hash_source") not in _HASH_SOURCES:
        rs.append(reason("provenance_incomplete"))
    file = Path(file)
    if not file.is_file() or file.is_symlink():
        rs.append(reason("artifact_missing"))
        return result("SG0", subject, reasons=rs, evidence=ev, policy=p)
    got, size = sha256_file(file, p["limits"]["max_file_bytes_hashed"])
    ev.update({"sha256": got, "size": size, "integrity": "sha256 equal to the lock" if got == entry.get("sha256") else "mismatch"})
    if got != entry.get("sha256"):
        rs.append(reason("hash_mismatch"))
    if entry.get("size") is not None and entry["size"] != size:
        rs.append(reason("size_mismatch"))
    if P.blocked_artifact(p, got):
        rs.append(reason("blocked_artifact", P.blocked_artifact(p, got)["reason"]))
    if entry.get("type") == "duckdb-extension":
        f = duckdb_footer(file)
        ev["footer"] = f
        if f is None or f["magic"] != "4" or f["abi"] != "CPP":
            rs.append(reason("corrupt_metadata"))
        else:
            if f["platform"] != entry.get("platform"):
                rs.append(reason("platform_mismatch"))
            if f["duckdb_version"] != entry.get("duckdb_version"):
                rs.append(reason("version_mismatch", "duckdb"))
            if f["extension_version"] != entry.get("version"):
                rs.append(reason("version_mismatch", "extension"))
    level = authenticity(entry, lock_trusted)
    levels = p["authenticity_levels"]
    ev["authenticity"] = level
    if levels.index(level) < levels.index(t["min_authenticity"]):
        rs.append(reason("authenticity_insufficient", f"{level} < {t['min_authenticity']}"))
    limits = [t["signature"]]
    return result("SG0", subject, reasons=rs, evidence=ev, policy=p, limits=limits,
                  inputs={"lock_entry_sha256": hashlib.sha256(repr(sorted(entry.items())).encode()).hexdigest()})
