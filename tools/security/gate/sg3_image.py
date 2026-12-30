"""SG3: evaluation of a final image without running it. pdr: security-relevant

Input: an image archive produced by `docker image save` (Docker archive with `manifest.json`, or an OCI
layout with `index.json` and `blobs/`), read as data. Nothing is extracted to the host filesystem and
nothing in it is executed. The layers are replayed in memory into a final file view:
- whiteouts `.wh.<name>` remove the lower entry (and its subtree), `.wh..wh..opq` hides the lower
  contents of a directory;
- symlinks and hard links are recorded with their targets and never followed; a hard link must point to
  an entry already present;
- names are normalised; absolute paths, `..` components, NUL, empty names, excessive depth or length,
  and archives over the policy limits (members, layers, bytes) are refused;
- device files are refused, except the five character devices of `DEVICES` (doc 76), each with exactly its path,
  type, numbers, owner and permissions. They are recorded, never created. FIFOs, block devices, any other device,
  links to or in place of an accepted device, and entries that replace one or sit below one are refused;
- regular files are hashed with SHA-256 when listed in `watch` (or all, up to the size limit).

Identities, kept distinct (doc 45 §4): the **config digest** is the SHA-256 of the image config, which
lists the uncompressed layer digests (`rootfs.diff_ids`), so it binds the file content; the **manifest
digest** binds the config and the (possibly compressed) layer blobs; an **image index digest** binds
the per-platform manifests; a **registry digest** (`RepoDigests`) is a manifest or index digest a
registry served; **file hashes** bind single files; **platform** (os/architecture/variant) comes from
the config. The **image ID** Docker reports is the config digest with the classic image store and the
top (index or manifest) digest with the containerd image store; SG3 verifies the whole chain, every
blob against its digest, and records which address the ID is. Only the image ID is used for execution
decisions; the others are recorded.

User and volumes (1.13.0, doc 87): the image must declare a numeric user other than zero, in the one form that needs nothing
from the image to be understood (`UID` or `UID:GID`, plain decimal). A name is refused even when it is not `root`: it means
whatever the image's own `/etc/passwd` says. A declared volume is refused: Docker would mount a writable folder there even with
`--read-only`. Docker reads the config with Go, which ignores letter case in keys and lets the last repeated key win, so a second
spelling of the keys read here is refused instead of being read differently from Docker.

Layer lists (1.14.0, doc 90): the same rule covers index, manifest, `manifest.json` and the `rootfs` of the config. A document must
be a manifest or an index, never both; it must be of the type its descriptor announces; a name may appear only once in the archive.

What will run (1.15.0, doc 97): entry point, command, health check, variables, working folder, shell and stop signal are read from the same
bytes, recorded, and shown to the person who approves (`review_text`). Whatever cannot be shown whole, exactly and without a secret is
refused, so an approval never covers something its text left out. A health check is shown, and the gate disables it (doc 98).
The value of a variable is shown, and kept in the evidence, only when `SAFE_VALUES` classifies it as safe (1.16.0, doc 98). Otherwise only its
name is; and if such a variable can change which code runs, the image is refused, because nobody could judge it.
"""

from __future__ import annotations

import gzip
import hashlib
import io
import json
import posixpath
import re
import tarfile
from pathlib import Path

from tools.security import evidence_sanitizer as ES
from tools.security.gate.contract import canonical, fail_closed, reason, result

WH, OPQ = ".wh.", ".wh..wh..opq"
MODULE_SHA256 = hashlib.sha256(Path(__file__).read_bytes()).hexdigest()  # recorded in the evidence (doc 76 §5)

# The only device files accepted in a layer (doc 76): path -> (major, minor, permissions). Character devices of root,
# as apko v1.5.22 writes them (`initDeviceFiles`). A constant, not policy: changing it is a reviewed code change.
DEVICES = {"dev/console": (5, 1, 0o620), "dev/null": (1, 3, 0o666), "dev/random": (1, 8, 0o666),
           "dev/urandom": (1, 9, 0o666), "dev/zero": (1, 5, 0o666)}
_DEVICE_PAX = {"mtime", "atime", "ctime", "uname", "gname"}  # any other extended header (name, owner, xattr) is refused


class ArchiveError(ValueError):
    pass


def _norm(name: str, limits: dict) -> str:
    if not name or "\0" in name:
        raise ArchiveError("empty or NUL name")
    n = name.replace("\\", "/")
    if n.startswith("/"):
        raise ArchiveError("absolute path")
    parts = [x for x in n.split("/") if x not in ("", ".")]
    if any(x == ".." for x in parts):
        raise ArchiveError("path traversal")
    if len(parts) > limits["max_path_depth"] or len(n) > limits["max_path_length"]:
        raise ArchiveError("path too deep or too long")
    return "/".join(parts)


def _open_blob(outer: tarfile.TarFile, name: str, limits: dict) -> bytes:
    try:
        m = outer.getmember(name)
    except KeyError as e:
        raise ArchiveError("missing blob") from e
    if not m.isfile() or m.size > limits["max_total_bytes"]:
        raise ArchiveError("blob is not a regular file or too large")
    f = outer.extractfile(m)
    return f.read() if f else b""


def _layer_stream(data: bytes) -> io.BytesIO:
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    elif data[:4] == b"\x28\xb5\x2f\xfd":
        raise ArchiveError("zstd layers not supported")
    return io.BytesIO(data)


def _device(m: tarfile.TarInfo, fs: dict, index: int) -> dict:
    """The record of an accepted device file, or `ArchiveError` naming what was found. `m.name` is compared as written:
    an alias (`./dev/null`, `dev//null`, `dev\\null`) is not the path of the list."""
    kind = "character" if m.ischr() else "block" if m.isblk() else "fifo"
    seen = f"{ascii(m.name[:200])} {kind} {m.devmajor}:{m.devminor} mode {m.mode:04o} owner {m.uid}:{m.gid} in layer {index}"
    if not m.ischr() or m.name not in DEVICES:
        raise ArchiveError(f"device or fifo in layer: {seen}")
    if (m.devmajor, m.devminor, m.mode) != DEVICES[m.name] or (m.uid, m.gid) != (0, 0):
        raise ArchiveError(f"device differs from the accepted one: {seen}")
    if m.size or m.linkname or set(m.pax_headers) - _DEVICE_PAX:
        raise ArchiveError(f"device with content, link name or extended attributes: {seen}")
    if (fs.get(posixpath.dirname(m.name)) or {}).get("type") != "dir":
        raise ArchiveError(f"device outside a real directory: {seen}")
    old = fs.get(m.name)
    if old is not None and (old["type"] != "device" or old["layer"] == index):
        raise ArchiveError(f"device replaces another entry: {seen}")
    return {"layer": index, "mode": m.mode, "size": 0, "type": "device", "major": m.devmajor, "minor": m.devminor}


def _remove_tree(fs: dict, path: str) -> None:
    for k in [k for k in fs if k == path or k.startswith(path + "/")]:
        del fs[k]


MAX_CAPTURE = 4 << 20


def apply_layer(fs: dict, layer: bytes, index: int, limits: dict, watch: set | None, counters: dict,
                capture: set | None = None, inspect=None) -> str:
    """Replay one uncompressed layer onto `fs`; returns the layer's diff_id (sha256 of the tar bytes). Paths in
    `capture` (data files such as a build-produced inventory, at most 4 MiB) also keep their bytes under `data`.
    `inspect(path, bytes)`: what it returns is kept under `seen`; a file too large to be read has no `seen`."""
    diff_id = "sha256:" + hashlib.sha256(layer).hexdigest()
    with tarfile.open(fileobj=io.BytesIO(layer), mode="r:") as t:
        members = []
        for m in t:
            counters["members"] += 1
            if counters["members"] > limits["max_archive_members"]:
                raise ArchiveError("too many archive members")
            members.append(m)
        opaque = set()
        for m in members:
            path = _norm(m.name, limits)
            base = posixpath.basename(path)
            if base == OPQ:
                opaque.add(posixpath.dirname(path))
        for d in opaque:  # opaque dir: hide lower content, keep this layer's
            for k in [k for k in fs if k.startswith((d + "/") if d else "") and k != d and fs[k]["layer"] < index]:
                del fs[k]
        for m in members:
            path = _norm(m.name, limits)
            base, parent = posixpath.basename(path), posixpath.dirname(path)
            if m.ischr() or m.isblk() or m.isfifo():  # before the whiteouts: a device is never one
                fs[path] = _device(m, fs, index)
                continue
            if base == OPQ:
                continue
            if base.startswith(WH):
                _remove_tree(fs, posixpath.join(parent, base[len(WH):]) if parent else base[len(WH):])
                continue
            if path in DEVICES and (m.issym() or m.islnk()):
                raise ArchiveError(f"link in place of a device: {path}")
            if any((fs.get(x) or {}).get("type") == "device" for x in (path, parent)):
                raise ArchiveError(f"entry replaces a device or is below one: {ascii(path[:200])}")
            entry = {"layer": index, "mode": m.mode, "size": m.size}
            if m.issym():
                entry.update(type="symlink", target=m.linkname)
            elif m.islnk():
                tgt = _norm(m.linkname, limits)
                if tgt not in fs:
                    raise ArchiveError(f"hard link to an absent entry: {ascii(path[:200])} -> {ascii(tgt[:200])}")
                if fs[tgt]["type"] == "device":
                    raise ArchiveError(f"hard link to a device: {ascii(path[:200])}")
                entry.update(type="hardlink", target=tgt, sha256=fs[tgt].get("sha256"))
                if "seen" in fs[tgt]:
                    entry["seen"] = fs[tgt]["seen"]
                if "data" in fs[tgt] and capture and path in capture:
                    entry["data"] = fs[tgt]["data"]
            elif m.isdir():
                entry.update(type="dir")
            elif m.isfile():
                entry.update(type="file")
                counters["bytes"] += m.size
                if counters["bytes"] > limits["max_total_bytes"]:
                    raise ArchiveError("archive larger than the policy limit")
                if (watch is None or path in watch) and m.size <= limits["max_file_bytes_hashed"]:
                    f = t.extractfile(m)
                    data = f.read() if f else b""
                    entry["sha256"] = hashlib.sha256(data).hexdigest()
                    if inspect is not None:
                        entry["seen"] = inspect(path, data)
                    if capture and path in capture and m.size <= MAX_CAPTURE:
                        entry["data"] = data
            else:
                raise ArchiveError("unsupported member type")
            if path in fs and fs[path].get("type") == "dir" and entry["type"] != "dir":
                _remove_tree(fs, path)
            fs[path] = entry
    return diff_id


def _blob(outer: tarfile.TarFile, name: str, limits: dict) -> bytes:
    """A blob whose name is its digest (`blobs/sha256/<hex>`) must hash to that digest."""
    data = _open_blob(outer, name, limits)
    if name.startswith("blobs/sha256/") and hashlib.sha256(data).hexdigest() != name.rsplit("/", 1)[-1]:
        raise ArchiveError("blob content does not match its digest")
    return data


def _by_digest(digest: str) -> str:
    algo, _, hexd = str(digest).partition(":")
    if algo != "sha256" or len(hexd) != 64 or any(c not in "0123456789abcdef" for c in hexd):
        raise ArchiveError("unsupported or malformed digest")
    return f"blobs/sha256/{hexd}"


_INDEX_TYPES = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
_MANIFEST_TYPES = ("application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")
_LAYER_TYPES = ("application/vnd.oci.image.layer.v1.tar", "application/vnd.oci.image.layer.v1.tar+gzip",
                "application/vnd.docker.image.rootfs.diff.tar", "application/vnd.docker.image.rootfs.diff.tar.gzip")
_OCI_KEYS = {k.casefold(): k for k in ("schemaVersion", "mediaType", "artifactType", "config", "layers", "fsLayers", "manifests", "subject",
                                       "digest", "size", "urls", "data", "platform", "os", "architecture", "variant", "annotations")}
_LEGACY_KEYS = {k.casefold(): k for k in ("Config", "Layers", "RepoTags", "Parent", "LayerSources")}


class _Object(dict):
    """A JSON object that remembers its keys as written, repeated ones included."""
    def __init__(self, pairs):
        super().__init__(pairs)
        self.written = [k for k, _ in pairs]


def _json(data: bytes):
    try:
        return json.loads(data.decode("utf-8"), object_pairs_hook=_Object)
    except RecursionError:
        raise ArchiveError("document nested too deep") from None


def _document(data: bytes, keys: dict):
    """An index or manifest in which no reader can find a second value: no key repeated, in any letter case, and the known ones only
    in their own spelling. Annotations are free text and are not read here."""
    doc = _json(data)
    todo = [doc]
    while todo:
        o = todo.pop()
        if isinstance(o, list):
            todo += o
        elif isinstance(o, _Object):
            folded = [k.casefold() for k in o.written]
            if len(set(folded)) != len(folded) or any(keys.get(f, k) != k for f, k in zip(folded, o.written, strict=True)):
                raise ArchiveError("ambiguous document: key repeated or in another spelling")
            todo += [v for k, v in o.items() if k != "annotations"]
    return doc


def _is(doc, kind: str, announced: str | None) -> dict:
    """`doc` as a manifest or an index, refused when it also carries the parts of the other (as containerd does, CVE-2021-41190)."""
    own, foreign, types = {"manifest": (("config", "layers"), ("manifests", "fsLayers"), _MANIFEST_TYPES),
                           "index": (("manifests",), ("config", "layers", "fsLayers"), _INDEX_TYPES)}[kind]
    if not isinstance(doc, dict) or any(k not in doc for k in own) or any(k in doc for k in foreign):
        raise ArchiveError(f"not only an {kind}" if kind == "index" else f"not only a {kind}")
    if doc.get("mediaType", types[0]) not in types or announced not in (None, *types) or (announced and doc.get("mediaType", announced) != announced):
        raise ArchiveError(f"{kind} of another type than announced")
    if not isinstance(doc[own[-1]], list) or not all(isinstance(x, dict) for x in doc[own[-1]]):
        raise ArchiveError(f"{kind} without a list of descriptors")
    return doc


def _legacy(outer: tarfile.TarFile, limits: dict) -> tuple[str, list[str]]:
    """The config and the layers of the one image `manifest.json` describes."""
    doc = _document(_open_blob(outer, "manifest.json", limits), _LEGACY_KEYS)
    if not isinstance(doc, list) or len(doc) != 1 or not isinstance(doc[0], dict):
        raise ArchiveError("archive must contain exactly one image")
    cfg, layers = doc[0].get("Config"), doc[0].get("Layers")
    if not isinstance(cfg, str) or not isinstance(layers, list) or not layers or not all(isinstance(x, str) for x in layers):
        raise ArchiveError("manifest.json without a config or a list of layers")
    return cfg, layers


def _unique_names(outer: tarfile.TarFile, limits: dict) -> set:
    """Two entries of one name are two documents: one reader takes the first and another the last."""
    names = [(m.name, _norm(m.name, limits)) for m in outer.getmembers() if not m.isdir()]
    if len({n for _, n in names}) != len(names) or any(a != n for a, n in names):
        raise ArchiveError("archive entry repeated or with an unusual name")
    return {n for _, n in names}


def _walk_index(outer: tarfile.TarFile, names: set, top: dict, limits: dict, platform: dict | None) -> tuple[dict, list[str]]:
    """From index.json's single entry to one image manifest; returns (manifest, chain of digests)."""
    chain, node, depth = [top["digest"]], top, 0
    while node.get("mediaType") in _INDEX_TYPES:
        depth += 1
        if depth > 4:
            raise ArchiveError("index nesting too deep")
        idx = _is(_document(_blob(outer, _by_digest(node["digest"]), limits), _OCI_KEYS), "index", node["mediaType"])
        want = platform or {"os": "linux", "architecture": "amd64"}
        cands = [m for m in idx["manifests"] if _by_digest(m["digest"]) in names
                 and all((m.get("platform") or {}).get(k) == v for k, v in want.items())]
        if len(cands) != 1:
            raise ArchiveError("index does not resolve to exactly one local manifest for the platform")
        node = cands[0]
        chain.append(node["digest"])
    man = _is(_document(_blob(outer, _by_digest(node["digest"]), limits), _OCI_KEYS), "manifest", node.get("mediaType"))
    if not man["layers"] or any(x.get("mediaType") not in _LAYER_TYPES for x in man["layers"]):
        raise ArchiveError("manifest without layers, or with one of an unknown type")
    return man, chain


def read_image(archive: Path, limits: dict, watch: set | None = None, platform: dict | None = None,
               capture: set | None = None, inspect=None) -> dict:
    """Identity chain: index.json entry -> (image index ->) manifest -> config -> layers, every blob checked
    against its digest. `identities` lists each content address; Docker reports as image ID the top digest
    with the containerd image store, the config digest with the classic store; both bind the layers."""
    with tarfile.open(archive, mode="r:") as outer:
        names = _unique_names(outer, limits)
        identities: dict = {}
        if "index.json" in names:
            idx = _is(_document(_open_blob(outer, "index.json", limits), _OCI_KEYS), "index", None)
            if len(idx["manifests"]) != 1:
                raise ArchiveError("archive must contain exactly one image")
            man, chain = _walk_index(outer, names, idx["manifests"][0], limits, platform)
            identities.update(top=chain[0], manifest=chain[-1], chain=chain)
            cfg_name = _by_digest(man["config"]["digest"])
            layers = [_by_digest(x["digest"]) for x in man["layers"]]
            if "manifest.json" in names and _legacy(outer, limits) != (cfg_name, layers):
                raise ArchiveError("manifest.json and index.json disagree")
        elif "manifest.json" in names:
            cfg_name, layers = _legacy(outer, limits)
        else:
            raise ArchiveError("not an image archive")
        if len(layers) > limits["max_layers"]:
            raise ArchiveError("too many layers")
        cfg_bytes = _blob(outer, cfg_name, limits)
        cfg = parse_config(cfg_bytes)
        identities["config"] = "sha256:" + hashlib.sha256(cfg_bytes).hexdigest()
        fs: dict = {}
        counters = {"members": 0, "bytes": 0}
        diff_ids = [apply_layer(fs, _layer_stream(_blob(outer, ln, limits)).getvalue(), i, limits, watch, counters, capture, inspect)
                    for i, ln in enumerate(layers)]
    expected = (cfg.get("rootfs") or {}).get("diff_ids") or []
    return {"image_id": identities["config"], "identities": identities, "manifest_digest": identities.get("manifest"),
            "platform": {k: cfg.get(k) for k in ("os", "architecture", "variant") if cfg.get(k)},
            "diff_ids": diff_ids, "diff_ids_match_config": diff_ids == expected, "files": fs,
            "container": cfg.get("config") or {}, "user": (cfg.get("config") or {}).get("User"), "volumes": (cfg.get("config") or {}).get("Volumes"), "layers": len(layers)}


_ID = r"(?:0|[1-9][0-9]{0,9})"
_USER = re.compile(rf"({_ID})(?::({_ID}))?")
MAX_ID = (1 << 31) - 1  # Docker's own limit (moby/sys/user)


def _only(obj, keys: tuple, where: str) -> None:
    """Each of `keys` at most once and in no other spelling that Go would take for it."""
    if not isinstance(obj, _Object):
        raise ArchiveError(f"{where} is not an object")
    for key in keys:
        if [k for k in obj.written if k.casefold() == key.casefold()] not in ([], [key]):
            raise ArchiveError(f"{where}: {key} repeated or in another spelling")


# Docker's container configuration, every field it has had. A key outside the list is refused: its effect is not known here.
_CONTAINER_KEYS = ("User", "Volumes", "Env", "Entrypoint", "Cmd", "Healthcheck", "WorkingDir", "Shell", "StopSignal", "StopTimeout", "ArgsEscaped",
                   "OnBuild", "ExposedPorts", "Labels", "Hostname", "Domainname", "AttachStdin", "AttachStdout", "AttachStderr", "Tty", "OpenStdin",
                   "StdinOnce", "Image", "NetworkDisabled", "MacAddress", "PublishService", "Memory", "MemorySwap", "CpuShares")
_HEALTH_TIMES = ("Interval", "Timeout", "StartPeriod", "StartInterval", "Retries")
MAX_CONFIG = 1 << 20


def _closed(obj, keys: tuple, where: str) -> None:
    _only(obj, keys, where)
    unknown = len(set(obj) - set(keys))
    if unknown:
        raise ArchiveError(f"{where}: {unknown} unknown key(s)")


def parse_config(data: bytes) -> dict:
    """The image config, refused when Docker could read something else in the same bytes, or something this code does not know."""
    if len(data) > MAX_CONFIG:
        raise ArchiveError("image config too large")
    cfg = _json(data)
    _only(cfg, ("config", "rootfs", "architecture", "os", "variant"), "image config")
    if cfg.get("rootfs") is not None:
        _only(cfg["rootfs"], ("type", "diff_ids"), "rootfs")
    if cfg.get("config") is not None:
        _closed(cfg["config"], _CONTAINER_KEYS, "container config")
        if cfg["config"].get("Healthcheck") is not None:
            _closed(cfg["config"]["Healthcheck"], ("Test", *_HEALTH_TIMES), "health check")
    return cfg


def user_problem(user) -> tuple[str, str] | None:
    """(code, detail) unless the declared user is certainly not root. The value itself is never repeated: it is image text."""
    if user is None:
        return "runs_as_root", "no user declared: Docker uses root"
    if not isinstance(user, str):
        return "user_not_proven", "the user is not text"
    name = user.partition(":")[0]
    if name.strip() == "" or name.strip().casefold() == "root" or re.fullmatch(r"[+-]?0+", name.strip()):
        return "runs_as_root", "the user is root, UID zero or empty"
    m = _USER.fullmatch(user)
    if not m or any(int(x) > MAX_ID for x in m.groups() if x):
        return "user_not_proven", "only UID or UID:GID in plain decimal is accepted; a name depends on files of the image"
    return None


def volumes_problem(volumes) -> tuple[str, str] | None:
    if volumes is None or (isinstance(volumes, dict) and not volumes):
        return None
    if not isinstance(volumes, dict):
        return "volumes_invalid", "Volumes is not an object"
    return "volumes_declared", f"{len(volumes)} declared: each one would be a writable folder"


# ---------------------------------------------------------------------------------------------- what will run (doc 97)
MAX_ITEMS, MAX_TEXT, MAX_SHOWN = 64, 1000, 16000  # variables or arguments; characters of one; characters of all, escaped
_VAR = re.compile(r"([A-Za-z_][A-Za-z0-9_.-]{0,63})=(.*)", re.S)
_SIGNAL = re.compile(r"[A-Z][A-Z0-9+-]{1,14}|[1-9][0-9]?")
_SECRET_NAME = re.compile(r"(?i)token|secret|passw|credential|private_?key|api_?key")
_SECRET_VALUE = re.compile(r"(?i)(?:token|secret|passw(?:or)?d|credentials?|private_?key|api_?key|authorization)[\"']?\s*[=:]\s*[\"']?[^\s\"']")
_IMAGE_PATH = {"local path", "local user path"}  # a home folder inside the image is not one of a person's machine
_CHANGES_CODE = re.compile(r"(?:LD_|PYTHON[A-Z]|PERL5|RUBY|OPENSSL_|SSL_CERT).*|PATH|BASH_ENV|ENV|GCONV_PATH|GLIBC_TUNABLES|NODE_OPTIONS|JAVA_TOOL_OPTIONS|_JAVA_OPTIONS")
_LOCALE = r"C|POSIX|C\.(?:UTF-8|utf8)|[a-z]{2}_[A-Z]{2}\.(?:UTF-8|utf8)"
_FOLDER = r"(?:/[a-z0-9][a-z0-9._-]{0,31}){1,6}"
# The only values shown: name and whole value, both. A constant, not policy: changing it is a reviewed code change.
SAFE_VALUES = {k: re.compile(v) for k, v in {
    "PATH": rf"{_FOLDER}(?::{_FOLDER}){{0,15}}", "LANG": _LOCALE, "LC_ALL": _LOCALE, "TZ": r"UTC|Etc/UTC", "container": r"oci", "SOURCE_DATE_EPOCH": r"[0-9]{1,10}",
    "SSL_CERT_FILE": r"/etc/ssl/certs/ca-certificates\.crt|/etc/pki/tls/certs/ca-bundle\.crt", "SSL_CERT_DIR": r"/etc/ssl/certs|/etc/pki/tls/certs",
    "PYTHON_VERSION": r"3\.[0-9]{1,2}\.[0-9]{1,2}", "PYTHONUNBUFFERED": r"1", "PYTHONDONTWRITEBYTECODE": r"1"}.items()}


class _Problem(ValueError):
    pass


def _sensitive(text: str) -> bool:
    """The whole text, and also what follows its first `=`: the sanitizer does not look for encoded data right after that sign."""
    san, kinds = ES.EvidenceSanitizer(), set()
    for x in {text, text.partition("=")[2]}:
        san.text(x)
        kinds |= set(san.findings_text(x))
    return bool((kinds | set(san.counts)) - _IMAGE_PATH) or bool(_SECRET_VALUE.search(text))


def _texts(v, what: str) -> list[str]:
    """A list of texts. A single text is refused: Docker reads it as a list of one, and the reader would not know."""
    if v is None:
        return []
    if not isinstance(v, list) or not all(isinstance(x, str) and "\0" not in x for x in v):
        raise _Problem("config_ambiguous", f"{what}: not a list of texts")
    if len(v) > MAX_ITEMS or any(len(x) > MAX_TEXT for x in v):
        raise _Problem("config_not_showable", f"{what}: more than {MAX_ITEMS} items, or one over {MAX_TEXT} characters")
    return list(v)


def _command(v, what: str) -> list[str]:
    a = _texts(v, what)
    if a and not a[0].strip():
        raise _Problem("config_ambiguous", f"{what}: empty program name")
    options = [i for i, x in enumerate(a) if x.startswith("-") and _SECRET_NAME.search(x.partition("=")[0])]
    if any("=" in a[i] or i + 1 < len(a) for i in options) or any(_sensitive(x) for x in (*a, " ".join(a))):
        raise _Problem("config_secret", f"{what}: holds what looks like a secret or an identifier")
    return a


def _variables(v) -> list[dict]:
    env, names, out = _texts(v, "variables"), set(), []
    for i, x in enumerate(env, 1):
        m = _VAR.fullmatch(x)
        if not m or m[1] in names:
            raise _Problem("config_ambiguous", f"variable {i} of {len(env)}: no NAME=value form, or a repeated name")
        names.add(m[1])
        if (m[2] and _SECRET_NAME.search(m[1])) or _sensitive(x):
            raise _Problem("config_secret", f"variable {i} of {len(env)}: holds what looks like a secret or an identifier")
        safe = m[1] in SAFE_VALUES and SAFE_VALUES[m[1]].fullmatch(m[2]) is not None
        if not safe and _CHANGES_CODE.fullmatch(m[1]):
            raise _Problem("config_not_showable", f"variable {i} of {len(env)}: can change which code runs, and its value is not one classified as safe")
        out.append({"name": m[1], "value": m[2] if safe else None})
    return out


def _health(h) -> dict | None:
    test = _command((h or {}).get("Test"), "health check")
    times = {k: 0 if (v := (h or {}).get(k)) is None else v for k in _HEALTH_TIMES}
    if any(type(x) is not int or x < 0 for x in times.values()):
        raise _Problem("config_ambiguous", "health check: a time or count that is not a positive number")
    if not test and not any(times.values()):
        return None
    if test == ["NONE"]:
        return None
    if not (len(test) == 2 and test[0] == "CMD-SHELL" or len(test) > 1 and test[0] == "CMD") or not test[1].strip():
        raise _Problem("config_ambiguous", "health check: not one of the forms NONE, CMD or CMD-SHELL")
    return {"test": test, **times}


def what_runs(c: dict, secrets: list[str] = ()) -> tuple[dict | None, list[tuple[str, str]]]:
    """(what Docker will run, problems). With a problem nothing is returned to show, and the reason never repeats text of the image."""
    out, problems = {}, []
    def simple(key, ok, what):
        v = c.get(key)
        if not ok(v):
            raise _Problem("config_ambiguous", what)
        return v
    steps = {
        "entrypoint": lambda: _command(c.get("Entrypoint"), "entry point"),
        "cmd": lambda: _command(c.get("Cmd"), "command"),
        "healthcheck": lambda: _health(c.get("Healthcheck")),
        "env": lambda: _variables(c.get("Env")),
        "shell": lambda: _command(c.get("Shell"), "shell"),
        "workdir": lambda: (_command([w], "working folder")[0] if (w := simple("WorkingDir", lambda v: v is None or isinstance(v, str) and (not v or v[0] == "/"),
                                                                              "working folder: not an absolute path")) else "/"),
        "stop_signal": lambda: simple("StopSignal", lambda v: v in (None, "") or isinstance(v, str) and _SIGNAL.fullmatch(v), "stop signal: unknown form") or None,
        "stop_timeout": lambda: simple("StopTimeout", lambda v: v is None or type(v) is int and v >= 0, "stop timeout: not a number")}
    for name, step in steps.items():
        try:
            out[name] = step()
        except _Problem as e:
            problems.append(e.args)
    if not problems and not out["entrypoint"] + out["cmd"]:
        problems.append(("command_absent", "neither an entry point nor a command: nothing to approve"))
    if any(s in x for s in secrets for v in (c.get("Env"), c.get("Entrypoint"), c.get("Cmd"), c.get("Shell"), [c.get("WorkingDir")], (c.get("Healthcheck") or {}).get("Test"))
           if isinstance(v, list) for x in v if isinstance(x, str)):  # by value: a hidden one is a leak too
        problems.append(("config_secret", "a secret of this job"))
    if not problems and len(canonical(out)) > MAX_SHOWN:
        problems.append(("config_not_showable", f"more than {MAX_SHOWN} characters in all"))
    return (None if problems else out), problems


def _quoted(v) -> str:
    """JSON, so exact and reversible, in ASCII, and without what a log or a page could read as a command or as markup."""
    s = json.dumps(v, ensure_ascii=True)
    for c in "<>&`":
        s = s.replace(c, f"\\u{ord(c):04x}")
    return s.replace("::", "\\u003a\\u003a").replace("##[", "\\u0023\\u0023[")


def review_text(raw: bytes, *, image_id: str, config_digest: str, secrets: list[str]) -> str:
    """What the approver reads, from the SG3 result with these exact bytes. `ArchiveError` when it is not of this image, or not complete."""
    doc = json.loads(raw)
    ev = doc.get("evidence") or {}
    ident, r = ev.get("identity") or {}, ev.get("runs")
    if doc.get("stage") != "SG3" or doc.get("status") != "pass" or (ident.get("image_id"), ident.get("config_digest")) != (image_id, config_digest):
        raise ArchiveError("the image evidence is not of this image")
    if not isinstance(r, dict) or not {"entrypoint", "cmd", "healthcheck", "env", "shell", "workdir", "stop_signal", "stop_timeout"} <= set(r):
        raise ArchiveError("the image evidence does not say what will run")
    h = r["healthcheck"]
    lines = [
        "--- What the container will run (from the image's configuration, exact, in JSON text) ---",
        f"Image ID: {image_id}  Config: {config_digest}  SG3 result: {hashlib.sha256(raw).hexdigest()}",
        f"Entry point: {_quoted(r['entrypoint'])}",
        f"Command: {_quoted(r['cmd'])}",
        f"Runs: {_quoted(r['entrypoint'] + r['cmd'])}  in {_quoted(r['workdir'])}",
        f"User: 10001:10001, fixed by the gate; the image declares {_quoted(ev.get('user'))}",
        "Health check: " + ("none declared" if h is None else f"DISABLED by the gate (--no-healthcheck). The image declares: {_quoted(h['test'])}  "
                            + "  ".join(f"{k}={h[k]}" for k in _HEALTH_TIMES) + "  (times in ns, 0 is Docker's default)"),
        f"Shell: {_quoted(r['shell']) if r['shell'] else 'default'}  Stop signal: {r['stop_signal'] or 'default'}  "
        f"Stop timeout: {'default' if r['stop_timeout'] is None else r['stop_timeout']}",
        f"Variables of the image: {len(r['env'])}",
        *(f"  {x['name']} = " + ("hidden: not classified as safe to show" if x["value"] is None else _quoted(x["value"]))
          + ("  <- ATTENTION, can change which code or certificates are used" if x["name"] != "PATH" and _CHANGES_CODE.fullmatch(x["name"]) else "") for x in r["env"]),
        "Not from the image: Docker adds HOSTNAME and HOME, PATH if absent, and proxy variables if its client on the machine has them (doc 88, N9).",
        "The absence of ATTENTION is not a guarantee."]
    text = "\n".join(lines) + "\n"
    values = [ev.get("user") or "", r["workdir"], *r["entrypoint"], *r["cmd"], *(x["value"] or "" for x in r["env"]), *r["shell"], *(h["test"] if h else [])]
    if any(s in x for s in secrets for x in (text, *values)):
        raise ArchiveError("a secret of this job is in the image's configuration")
    return text


def identity_kind(img: dict, image_id: str) -> str | None:
    """Which verified content address equals the ID Docker reports (None: no match)."""
    ids = img["identities"]
    if image_id == ids.get("config"):
        return "config digest (classic image store)"
    if image_id == ids.get("top"):
        return "index or manifest digest (containerd image store)"
    return None


@fail_closed("SG3")
def check(subject: str, *, archive: Path, pol: dict, expected_image_id: str, expected_binaries: dict,
          registry_digests: list[str] | None = None, platform: dict | None = None,
          secrets: list[str] = ()) -> dict:
    """`expected_binaries`: {path in image: sha256} from SG0 locks (gated binaries embedded). `secrets`: the job's own, looked for by value."""
    p = pol["policy"]
    try:
        img = read_image(Path(archive), p["limits"], watch=set(expected_binaries) or None, platform=platform)
    except (ArchiveError, tarfile.TarError, OSError, ValueError, KeyError) as e:
        return result("SG3", subject, reasons=[reason("archive_invalid", str(e))], policy=p)
    rs = []
    kind = identity_kind(img, expected_image_id)
    if kind is None:
        rs.append(reason("identity_mismatch", "no verified content address of the archive equals the evaluated image ID"))
    if not img["diff_ids_match_config"]:
        rs.append(reason("layers_mismatch", "layer digests differ from the config rootfs"))
    if any(b["id"] in (img["identities"].get("config"), img["identities"].get("top")) for b in p["blocked_images"]):
        rs.append(reason("blocked_image"))
    if platform and any(img["platform"].get(k) != v for k, v in platform.items()):
        rs.append(reason("platform_mismatch"))
    rs += [reason(*x) for x in (user_problem(img["user"]), volumes_problem(img["volumes"])) if x]
    runs, problems = what_runs(img["container"], secrets)
    rs += [reason(*x) for x in problems]
    blocked = {b["sha256"] for b in p["blocked_artifacts"]}
    found = {}
    for path, want in expected_binaries.items():
        e = img["files"].get(_norm(path, p["limits"]))
        got = e.get("sha256") if e else None
        found[path] = got
        if e is None:
            rs.append(reason("binary_missing", path))
        elif e.get("type") not in ("file", "hardlink"):
            rs.append(reason("binary_not_regular", path))
        elif got != want:
            rs.append(reason("binary_mismatch", path))
    for path, e in img["files"].items():
        if e.get("sha256") in blocked:
            rs.append(reason("blocked_artifact_in_image", path))
    ev = {"identity": {"image_id": expected_image_id, "id_kind": kind, "config_digest": img["identities"]["config"],
                       "manifest_digest": img["manifest_digest"], "chain": img["identities"].get("chain", []),
                       "registry_digests": registry_digests or [], "used_for_decisions": "image_id"},
          "platform": img["platform"], "layers": img["layers"], "diff_ids": img["diff_ids"], "user": img["user"], "volumes": img["volumes"] or {}, "runs": runs,
          "binaries": found,
          "files_indexed": len(img["files"]), "module_sha256": MODULE_SHA256,
          "devices": [{"path": k, **{x: e[x] for x in ("layer", "major", "minor", "mode")}}
                      for k, e in sorted(img["files"].items()) if e["type"] == "device"]}
    return result("SG3", subject, reasons=rs, evidence=ev, policy=p,
                  limits=["files outside `watch` are listed, not hashed; content not executed"])
