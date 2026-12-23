#!/usr/bin/env python3
"""Lock of `cryptography` for CI (CI-CRYPTO; doc 79). Standard library only; reads PyPI and nothing else.

    python3 -I tools/requirements/lock_crypto.py            # regenerate in memory, compare with crypto.txt, exit 1 if different
    python3 -I tools/requirements/lock_crypto.py --write    # write crypto.txt

It does not replace or call `lock.sh`, which starts a container and stays blocked by the preventive gate. **No package is installed,
imported or executed here**: each wheel is downloaded to memory, its size and SHA-256 are compared with PyPI's metadata, and its own
METADATA is read. It refuses if:
- the dependencies declared inside a wheel are not exactly the ones reviewed below (so the set stays transitively complete);
- a release is yanked, or PyPI lists a known vulnerability for it;
- the control release, which has known vulnerabilities, comes back without any (the vulnerability data would be useless).

Only the wheels CI and the developers need are locked: Linux x86_64, CPython 3.13 and 3.14. Any other file, source archives
included, fails the hash check of pip.
"""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import sys
import urllib.request
import zipfile
from email.parser import BytesParser
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE / "crypto.txt"
LINUX = "manylinux2014_x86_64.manylinux_2_17_x86_64"
# name -> version, wheels, and every Requires-Dist of the wheel -> the locked package it needs (None: does not apply here)
PACKAGES = {
    "cffi": ("2.1.1", [f"cffi-2.1.1-cp3{n}-cp3{n}-{LINUX}.whl" for n in (13, 14)],
             {'pycparser; implementation_name != "PyPy"': "pycparser"}),
    "cryptography": ("51.0.1", ["cryptography-51.0.1-cp311-abi3-manylinux_2_34_x86_64.whl"],
                     {"cffi>=2.0.0 ; platform_python_implementation != 'PyPy'": "cffi",
                      "cffi>=2.1.1 ; python_full_version >= '3.15' and platform_python_implementation != 'PyPy'": "cffi",
                      "typing-extensions>=4.13.2 ; python_full_version < '3.11'": None,
                      "bcrypt>=3.1.5 ; extra == 'ssh'": None}),
    "pycparser": ("3.12", ["pycparser-3.12-py3-none-any.whl"], {}),
}
CONTROL = ("cryptography", "41.0.0")  # a release with published vulnerabilities
HOSTS = ("https://pypi.org/", "https://files.pythonhosted.org/")
MAX_BYTES = 32 << 20


class Refused(Exception):
    pass


def need(ok: bool, what: str) -> None:
    if not ok:
        raise Refused(what)


def fetch(url: str) -> bytes:
    need(url.startswith(HOSTS), f"not a PyPI address: {url}")
    with urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "pdr-security-gate"}), timeout=60) as r:
        need(r.geturl().startswith(HOSTS), "redirected outside PyPI")
        data = r.read(MAX_BYTES + 1)
    need(len(data) <= MAX_BYTES, "file too large")
    return data


def release(name: str, version: str, get) -> dict:
    return json.loads(get(f"https://pypi.org/pypi/{name}/{version}/json"))


def requires(wheel: bytes, name: str, version: str) -> list[str]:
    with zipfile.ZipFile(io.BytesIO(wheel)) as z:
        meta = [n for n in z.namelist() if n.count("/") == 1 and n.endswith(".dist-info/METADATA")]
        need(len(meta) == 1, f"{name}: METADATA")
        m = BytesParser().parsebytes(z.read(meta[0]))
    need((m["Name"].lower(), m["Version"]) == (name, version), f"{name}: the wheel names another package")
    return m.get_all("Requires-Dist") or []


def lock(get=fetch) -> str:
    need(bool(release(*CONTROL, get)["vulnerabilities"]), "control release without vulnerabilities: PyPI's data is not usable")
    out = ["# Hash-locked (CI-CRYPTO; doc 79). Source: tools/requirements/crypto.in. Regenerate: tools/requirements/lock_crypto.py",
           "# Wheels only: Linux x86_64, CPython 3.13 and 3.14."]
    for name, (version, wheels, deps) in sorted(PACKAGES.items()):
        d = release(name, version, get)
        need(d["info"]["version"] == version and not d["info"]["yanked"], f"{name} {version}: yanked or another version")
        need(d["vulnerabilities"] == [], f"{name} {version}: known vulnerabilities {[v.get('id') for v in d['vulnerabilities'] or []]}")
        files, hashes = {u["filename"]: u for u in d["urls"]}, []
        for w in wheels:
            need(w in files, f"{w}: not published")
            u = files[w]
            data = get(u["url"])
            got = hashlib.sha256(data).hexdigest()
            need(not u["yanked"] and len(data) == u["size"] and got == u["digests"]["sha256"], f"{w}: size, hash or state")
            need(sorted(requires(data, name, version)) == sorted(deps), f"{w}: dependencies differ from the reviewed ones")
            hashes.append(got)
        need(all(x in PACKAGES for x in deps.values() if x), f"{name}: a dependency is not locked")
        out.append(" \\\n".join([f"{name}=={version}", *(f"    --hash=sha256:{h}" for h in sorted(hashes))]))
    return "\n".join(out) + "\n"


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--write", action="store_true")
    a = ap.parse_args(argv)
    try:
        text = lock()
    except Refused as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    if a.write:
        OUT.write_text(text)
    same = OUT.is_file() and OUT.read_text() == text
    print(f"{OUT.name}: {'matches PyPI' if same else 'DIFFERENT'}; {len(PACKAGES)} packages, no known vulnerability listed by PyPI")
    return 0 if same else 1


if __name__ == "__main__":
    sys.exit(main())
