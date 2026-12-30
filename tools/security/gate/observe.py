"""What the bytes of the image have inside, and its comparison with the declared inventory (1.17.0, doc 105). pdr: security-relevant

An inventory is written by a build, from the lists that build had. SG1 used to accept it as it was, so a library copied inside another
and left out of the list was never looked for. This module reads the final files of the image archive itself, as data, and refuses every
difference. Nothing read here is executed, imported or written to disk.

`observe` looks at every regular file of the final file system, and inside zip, tar, gzip, bzip2 and xz:

- **native** (machine code, recognised by its first bytes and never by its name): the texts of `LIBRARIES` found in it;
- **java**, **web**: they have no comparison yet, so they are refused unless a system package owns them;
- **unreadable**: too large, too deep, damaged, packed or of an unsupported compression. Not read is not empty: refused.

A file is left to the conventional scan only when an installed system package owns it **and** its content has the hash that package's own
record gives. Everything else has to be in the inventory, by the hash of its bytes.

`reconcile` compares both. For machine code each component must be a library of `LIBRARIES`, be seen in the bytes, have the version the
bytes show and carry every identity the vulnerability sources use for it. A library whose copy shows no version is refused
(`component_version_unproven`): its declared version is a statement nobody checked. The only other proof accepted is the one of contract
1.3 (`supplementary`), and only for a library without a scanner identity.

Limits: a library without a text in `LIBRARIES`, or whose texts were changed, is not found. Python source, data files and what a system
package copied inside its own files are not compared. Ownership rests on the package database of the image, which the build could alter:
the recipe is authorized by its hash. Provider- and candidate-neutral.
"""

from __future__ import annotations

import base64
import bz2
import dataclasses
import hashlib
import io
import lzma
import re
import tarfile
import zipfile
import zlib
from pathlib import Path

from tools.security.gate import sg3_image as SG3
from tools.security.gate.contract import reason

SCHEMA = "pdr.image-observation/1.0"
MAX_DEPTH, MAX_EXPANDED, MAX_MEMBERS = 3, 2 << 30, 200_000  # archives inside archives; bytes and entries read from all of them
MAX_DETAILS = 10  # reasons with the same code that are spelled out; the rest is counted
_VERSION = rb"(\d+\.\d+(?:\.\d+)*)"


@dataclasses.dataclass(frozen=True)
class Library:
    """`texts`: any one of them means the library is there. `version`: a pattern whose group is the version, or None when a copy shows
    none. `identities`: vendor:product names of the vulnerability sources, all of them required. `newest`: the file has a history of
    versions and the highest one is its own."""
    texts: tuple[bytes, ...]
    aliases: tuple[str, ...] = ()
    version: bytes | None = None
    identities: tuple[str, ...] = ()
    newest: bool = False


LIBRARIES = {
    # the first text is Brotli's static dictionary: data the decoder needs, which no renaming of symbols changes
    "brotli": Library((b"timedownlifeleftbackcodedatashowonly", b"BrotliDecoder"), ("libbrotli", "libbrotlidec", "libbrotlicommon"),
                      identities=("google:brotli",)),
    "openssl": Library((), ("libssl", "libcrypto"), rb"OpenSSL " + _VERSION + rb"[a-z]{0,2}(?:-[a-z0-9]+)? \d{1,2} [A-Z][a-z]{2} \d{4}", ("openssl:openssl",)),
    "curl": Library((b"curl_easy_perform",), ("libcurl",), rb"libcurl/" + _VERSION, ("haxx:curl",)),
    "zlib": Library((), ("libz",), rb"(?:de|in)flate " + _VERSION + rb"[\w.-]* Copyright", ("zlib:zlib",)),
    "expat": Library((), ("libexpat",), rb"expat_" + _VERSION, ("libexpat_project:libexpat",)),
    "libpq": Library((b"PQconnectStartParams",), ("postgresql",), identities=("postgresql:postgresql",)),
    "mbedtls": Library((b"mbedtls_", b"duckdb_mbedtls"), ("mbed-tls",), identities=("arm:mbed_tls", "trustedfirmware:mbed_tls")),
    "sqlite": Library((b"CREATE TABLE x(type text,name text,tbl_name text,rootpage int,sql text)",), ("sqlite3", "libsqlite3"), identities=("sqlite:sqlite",)),
    "libxml2": Library((b"xmlParseDocument",), identities=("xmlsoft:libxml2",)),
    "duckdb": Library((b"duckdb_libpgquery", b"N6duckdb"), version=rb"\0v(\d+\.\d+\.\d+)\0", newest=True),
    # no identity that the scanner was seen to answer for: only the proof of contract 1.3 can clear them
    "abseil": Library((b"4absl",)),
    "aws-sdk-cpp": Library((b"aws-sdk-cpp/",), version=rb"aws-sdk-cpp/" + _VERSION),
    "azure-sdk-for-cpp": Library((b"5Azure7Storage",)),
    "bzip2": Library((b"bzip2/libbzip2",), ("libbz2",)),
    "c-ares": Library((b"ares_init_options",)),
    "cpp-httplib": Library((b"cpp-httplib",), ("httplib",)),
    "fastpforlib": Library((b"fastpforlib",)),
    "fmt": Library((b"duckdb_fmt",)),
    "fsst": Library((b"duckdb_fsst",)),
    "google-cloud-cpp": Library((b"6google5cloud",)),
    "grpc": Library((b"grpc_core",)),
    "hyperloglog": Library((b"duckdb_hll",)),
    "icu": Library((b"icudt", b"N6icu_"), ("icu4c",)),
    "jemalloc": Library((b"<jemalloc>",)),
    "lz4": Library((b"LZ4_versionString",), ("liblz4",)),
    "miniz": Library((b"mz_inflateInit2",)),
    "protobuf": Library((b"6google8protobuf",)),
    "re2": Library((b"3re23RE2",)),
    "roaring": Library((b"roaring_bitmap",), ("croaring",)),
    "skiplist": Library((b"duckdb_skiplistlib",)),
    "snappy": Library((b"N6snappy",)),
    "thrift": Library((b"6thrift",)),
    "utf8proc": Library((b"utf8proc_",)),
    "xz": Library((b"lzma_stream_decoder",), ("liblzma", "xz-utils")),
    "yyjson": Library((b"yyjson_",)),
    "zstd": Library((b"ZSTD_versionString",), ("libzstd",)),
}
_NAMES = {n: lib for lib, x in LIBRARIES.items() for n in (lib, *x.aliases)}
_IDENTITIES = {i: lib for lib, x in LIBRARIES.items() for i in x.identities}
_NATIVE = (b"\x7fELF", b"MZ", b"!<arch>\n", b"!<thin>\n", b"\0asm", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
           b"\xcf\xfa\xed\xfe")
_ZSTD = b"\x28\xb5\x2f\xfd"
_DPKG_SUMS = re.compile(r"var/lib/dpkg/info/([a-z0-9][a-z0-9+.-]*)(?::[a-z0-9-]+)?\.md5sums")
_APK_DB = ("lib/apk/db/installed", "usr/lib/apk/db/installed")
_CPE = re.compile(r"cpe:2\.3:a:((?:[^:\\]|\\.)+):((?:[^:\\]|\\.)+):((?:[^:\\]|\\.)+)(?::(?:[^:\\]|\\.)+){7}")


def libraries_in(data: bytes) -> dict[str, list[str]]:
    """Library -> versions its bytes show (empty when they show none)."""
    out = {}
    for name, lib in LIBRARIES.items():
        seen = {m.decode() for m in re.findall(lib.version, data)} if lib.version else set()
        if lib.newest and seen:
            seen = {max(seen, key=lambda v: tuple(map(int, v.split("."))))}
        if seen or any(t in data for t in lib.texts):
            out[name] = sorted(seen)
    return out


class _Reader:
    """Looks at one file at a time; the limits are for the whole image."""

    def __init__(self):
        self.expanded = self.members = 0

    def __call__(self, path: str, data: bytes) -> dict:
        if path in _APK_DB or _DPKG_SUMS.fullmatch(path) or path in ("var/lib/dpkg/status", "etc/os-release", "usr/lib/os-release"):
            return {"db": data, "items": []}
        items: list[dict] = []
        self._look("", path, data, 0, items)
        return {"items": items}

    def _look(self, inside: str, name: str, data: bytes, depth: int, items: list[dict]) -> None:
        def add(kind: str, **more) -> None:
            items.append({"inside": inside, "kind": kind, "sha256": hashlib.sha256(data).hexdigest(), "md5": hashlib.md5(data, usedforsecurity=False).hexdigest(),
                          "sha1": hashlib.sha1(data, usedforsecurity=False).hexdigest(), **more})
        low = name.lower()
        if low.endswith((".jar", ".war", ".ear", ".class")):
            return add("java")
        if low.endswith((".js", ".mjs", ".cjs")):
            return add("web")
        if data.startswith(_NATIVE):
            if b"UPX!" in data[:4096]:
                return add("unreadable")  # packed: its texts cannot be seen
            add("native", libraries=libraries_in(data))
        try:
            parts = self._parts(data)
            if parts is None:
                return
            if depth >= MAX_DEPTH:
                raise ValueError("too deep")
            for part, content in parts:
                self.members += 1
                self.expanded += len(content)
                if self.members > MAX_MEMBERS or self.expanded > MAX_EXPANDED:
                    raise ValueError("too large")
                self._look(f"{inside}!{part}", part, content, depth + 1, items)
        except (ValueError, OSError, EOFError, RuntimeError, NotImplementedError, KeyError, zlib.error, lzma.LZMAError, tarfile.TarError, zipfile.BadZipFile):
            add("unreadable")

    def _parts(self, data: bytes):
        """(name, bytes) of what is inside, or None when it is not something that holds other files."""
        left = MAX_EXPANDED - self.expanded
        if data[:2] == b"\x1f\x8b":
            return self._stream(zlib.decompressobj(31), data, left)
        if data[:6] == b"\xfd7zXZ\0":
            return self._stream(lzma.LZMADecompressor(), data, left)
        if data[:3] == b"BZh" and data[4:10] == b"1AY&SY":
            return self._stream(bz2.BZ2Decompressor(), data, left)
        if data[:4] == _ZSTD or data[:6] == b"7z\xbc\xaf\x27\x1c":
            raise ValueError("unsupported compression")
        if data[257:262] == b"ustar":
            return self._tar(data)
        if data[:4] == b"PK\x03\x04" or zipfile.is_zipfile(io.BytesIO(data)):
            return self._zip(data, left)
        return None

    @staticmethod
    def _stream(d, data: bytes, left: int):
        out = d.decompress(data, left + 1)
        if len(out) > left or not d.eof or d.unused_data.strip(b"\0"):  # a second stream after the first would go unread
            raise ValueError("too large, cut short or with more than one stream")
        yield "content", out

    @staticmethod
    def _tar(data: bytes):
        with tarfile.open(fileobj=io.BytesIO(data), mode="r:") as t:
            for m in t:
                if m.isfile():
                    yield m.name, t.extractfile(m).read()

    @staticmethod
    def _zip(data: bytes, left: int):
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            if sum(i.file_size for i in z.infolist()) > left:
                raise ValueError("too large")
            for i in z.infolist():
                if not i.is_dir():
                    yield i.filename, z.read(i)


def _owners(files: dict) -> dict[str, tuple[str, str]]:
    """Path -> (hash name, hash) as recorded by the installed system packages."""
    def text(path: str) -> str:
        e = files.get(path) or {}
        return ((e.get("seen") or {}).get("db") or b"").decode("utf-8", "replace") if e.get("type") == "file" else ""
    out: dict[str, tuple[str, str]] = {}
    installed = {m[1] for p in text("var/lib/dpkg/status").split("\n\n")
                 if (m := re.search(r"(?m)^Package: (\S+)$", p)) and re.search(r"(?m)^Status: install ok installed$", p)}
    for path in files:
        if (m := _DPKG_SUMS.fullmatch(path)) and m[1] in installed:
            for line in text(path).splitlines():
                if f := re.fullmatch(r"([0-9a-f]{32})  (\S.*)", line):
                    out[f[2]] = ("md5", f[1])
    for db in _APK_DB:
        folder = name = ""
        for line in text(db).splitlines():
            key, _, value = line.partition(":")
            if key == "F":
                folder, name = value, ""
            elif key == "R":
                name = f"{folder}/{value}" if folder else value
            elif key == "Z" and name and value.startswith("Q1"):
                out[name] = ("sha1", base64.b64decode(value[2:]).hex())
    for top in ("bin", "sbin", "lib", "lib64"):  # recorded under /lib, really in /usr/lib
        if (files.get(top) or {}).get("type") == "symlink" and files[top]["target"].strip("/") == f"usr/{top}":
            out.update({f"usr/{p}": h for p, h in list(out.items()) if p.startswith(top + "/")})
    return out


def observe(archive: Path, limits: dict, artifacts: list[str]) -> dict:
    """`artifacts`: the names of the inventory's artifacts, whose hashes are returned even when they are not machine code."""
    want = {SG3._norm(a, limits): a for a in artifacts}
    img = SG3.read_image(archive, limits, inspect=_Reader())
    fs, owners = img["files"], _owners(img["files"])
    files, system, read = [], 0, 0
    for path, e in sorted(fs.items()):
        if e["type"] not in ("file", "hardlink"):
            continue
        read += 1
        seen = e.get("seen")
        if seen is None:
            files.append({"path": path, "inside": "", "kind": "unreadable", "sha256": None, "libraries": {}})
            continue
        whole = next((x for x in seen["items"] if not x["inside"]), None)  # only a file that is itself an item has its hashes kept
        algo, digest = owners.get(path, (None, None))
        if whole is not None and algo and whole[algo] == digest:
            system += 1
            continue
        files += [{"path": path, "inside": x["inside"], "kind": x["kind"], "sha256": x["sha256"], "libraries": x.get("libraries", {})} for x in seen["items"]]
    os_text = next((((fs.get(p) or {}).get("seen") or {}).get("db", b"") for p in ("etc/os-release", "usr/lib/os-release")
                    if (fs.get(p) or {}).get("type") == "file"), b"").decode("utf-8", "replace")
    os_id = re.search(r"(?m)^ID=\"?([a-z0-9._-]+)\"?$", os_text)
    return {"schema": SCHEMA, "image_config": img["identities"]["config"].removeprefix("sha256:"), "files_read": read, "system_files": system,
            "system_id": os_id[1] if os_id else None, "files": files,
            "artifacts": {a: (fs.get(p) or {}).get("sha256") if (fs.get(p) or {}).get("type") in ("file", "hardlink") else None for p, a in want.items()}}


# ---------------------------------------------------------------------------------------------- comparison
def identity(cpe) -> tuple[str, str] | None:
    """(vendor:product, version) of a CPE 2.3 name of an application, or None."""
    m = _CPE.fullmatch(cpe) if isinstance(cpe, str) else None
    return (f"{m[1]}:{m[2]}", re.sub(r"\\(.)", r"\1", m[3])) if m else None


def _component(c: dict) -> tuple[str | None, str | None]:
    """(library, problem): what the component says it is, by its name and by its CPE, which must agree with each other and with its version."""
    by_name = _NAMES.get(str(c["name"]).lower())
    if c.get("cpe") is None:
        return by_name, None
    got = identity(c["cpe"])
    if got is None or got[1] != c.get("version"):
        return by_name, "its CPE is malformed or of another version"
    by_cpe = _IDENTITIES.get(got[0])
    if by_name and LIBRARIES[by_name].identities and by_cpe != by_name or (by_cpe and by_name and by_cpe != by_name):
        return by_name, "its CPE is not one of this library"
    if (by_name or by_cpe) and LIBRARIES[by_name or by_cpe].identities and c.get("cpe_status") is not None:
        return by_name or by_cpe, "it has a scanner identity and cannot be declared as inferred"
    return by_name or by_cpe, None


def reconcile(inventory: dict, obs: dict | None, *, image_config: str | None, proven_by_source: set) -> tuple[list[dict], dict]:
    """(reasons, evidence). `proven_by_source`: keys "<artifact>::<component>" that `supplementary.evaluate` accepted."""
    if not isinstance(obs, dict) or obs.get("schema") != SCHEMA:
        return [reason("observation_missing", "the bytes of the image were not read")], {}
    found: list[tuple[str, str]] = []
    if not image_config or obs.get("image_config") != image_config:
        found.append(("observation_of_another_image", "the bytes read are not of the image that was scanned"))
    by_sha: dict[str, list[dict]] = {}
    names = [a["name"] for a in inventory["artifacts"]]
    found += [("inventory_inconsistent", f"{n}: listed more than once") for n in sorted({n for n in names if names.count(n) > 1})]
    for a in inventory["artifacts"]:
        seen = (obs.get("artifacts") or {}).get(a["name"])
        if seen is None:
            found.append(("artifact_not_in_image", a["name"]))
        elif seen != a.get("sha256"):
            found.append(("artifact_hash_divergent", a["name"]))
        else:
            by_sha.setdefault(seen, []).append(a)
        rows = [(c["name"], c.get("version"), c.get("cpe")) for c in a["components"]]
        if len(set(rows)) != len(rows):
            found.append(("inventory_inconsistent", f"{a['name']}: a component listed more than once"))
        found += [("component_identity_divergent", f"{c['name']} in {a['name']}: {p}") for c in a["components"] if (p := _component(c)[1])]
    compared, native = 0, {f["sha256"] for f in obs["files"] if f["kind"] == "native"}
    found += [("content_not_comparable", f"{a['name']}: it has components and is not machine code") for h, same in by_sha.items() if h not in native
              for a in same if a["components"]]
    for f in obs["files"]:
        where = f["path"] + f["inside"]
        if f["kind"] == "unreadable":
            found.append(("content_unreadable", where))
        elif f["kind"] != "native":
            found.append(("content_not_comparable", f"{f['kind']}: {where}"))
        elif f["sha256"] not in by_sha:
            found.append(("native_file_undeclared", where + (": has " + ", ".join(sorted(f["libraries"])) if f["libraries"] else "")))
        else:
            compared += 1
            for a in by_sha[f["sha256"]]:
                found += _compare(a, f["libraries"], proven_by_source)
    found = sorted(set(found))
    out = []
    for code in sorted({c for c, _ in found}):
        details = [d for c, d in found if c == code]
        out += [reason(code, d) for d in details[:MAX_DETAILS]]
        if len(details) > MAX_DETAILS:
            out.append(reason(code, f"and {len(details) - MAX_DETAILS} more"))
    return out, {"files_read": obs["files_read"], "system_files": obs["system_files"], "native_compared": compared, "differences": len(found)}


def _compare(a: dict, seen: dict, proven_by_source: set) -> list[tuple[str, str]]:
    """The components of one artifact of machine code against the libraries its bytes show."""
    out, declared = [], {}
    if not a["components"]:
        out.append(("artifact_without_components", a["name"]))
    for c in a["components"]:
        lib, where = _component(c)[0], f"{c['name']} in {a['name']}"
        if lib is None:
            out.append(("component_not_comparable", f"{where}: the gate has no way to see this library in machine code"))
            continue
        declared.setdefault(lib, []).append(c)
        if lib not in seen:
            out.append(("component_not_observed", where))
        elif seen[lib] and c.get("version") not in seen[lib]:
            out.append(("component_version_divergent", f"{where}: declared {c.get('version')}, the bytes show {', '.join(seen[lib])}"))
        elif not seen[lib] and f"{a['name']}::{c['name']}" not in proven_by_source:
            out.append(("component_version_unproven", f"{where}: declared {c.get('version')}, the bytes show no version"))
    for lib, versions in seen.items():
        for v in versions or [None]:
            mine = [c for c in declared.get(lib, []) if v is None or c.get("version") == v]
            if not mine:
                out.append(("embedded_component_undeclared", f"{lib}{' ' + v if v else ''} in {a['name']}"))
                continue
            missing = set(LIBRARIES[lib].identities) - {i[0] for c in mine if (i := identity(c.get("cpe")))}
            out += [("component_identity_incomplete", f"{lib} in {a['name']}: {i} missing") for i in sorted(missing)]
    return out
