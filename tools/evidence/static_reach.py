#!/usr/bin/env python3
"""Can a Python program reach a library, by the package files of its base image? Static: nothing is executed (doc 102).

    python3 -I tools/evidence/static_reach.py --packages DIR --program FILE --module sqlite3 --library libsqlite3.so --python 3.15 [--output FILE]

DIR holds the `.apk` files of the base's signed package list, read as data. Two questions, both answered on the safe side:

1. modules: every import of the program and of what it imports, followed through the interpreter's own library, **also those inside
   functions that are never called** and the `lazy` ones; start-up modules included;
2. libraries: what the interpreter and every extension module so reached are linked to, followed to the end.

A file that cannot be read as Python counts as a failure, not as "no import". A control repeats both on the module itself, which must be
found. Limit: imports by a computed name and `dlopen` are not followed; the program is searched for the words that would do that.
"""

from __future__ import annotations

import argparse
import ast
import hashlib
import json
import os
import re
import struct
import sys
import tarfile
from pathlib import Path

SCHEMA = "pdr.static-reach/1.0"
START = ("site", "encodings", "encodings.aliases", "encodings.ascii", "encodings.latin_1", "encodings.utf_8", "io", "abc", "codecs", "os", "stat",
         "posixpath", "genericpath", "_collections_abc", "runpy")
DYNAMIC = ("__import__", "importlib", "exec(", "eval(", "ctypes", "cffi", "dlopen", "subprocess", "pickle", "runpy")
LAZY = re.compile(rb"(?m)^([ \t]*)lazy (import|from) ")


def read_packages(folder: Path) -> tuple[dict, dict]:
    """(path -> bytes, or ("link", target); package file -> SHA-256)."""
    files, packages = {}, {}
    for p in sorted(folder.glob("*.apk")):
        packages[p.name] = hashlib.sha256(p.read_bytes()).hexdigest()
        with tarfile.open(p, "r:gz", ignore_zeros=True) as t:
            for m in t:
                if m.isreg():
                    files[m.name] = t.extractfile(m).read()
                elif m.issym():
                    files.setdefault(m.name, ("link", m.linkname))
    return files, packages


def needed(b: bytes) -> list[str]:
    """DT_NEEDED of a 64-bit little-endian ELF file."""
    start, = struct.unpack_from("<Q", b, 32)
    size, count = struct.unpack_from("<HH", b, 54)
    loads, dynamic = [], None
    for i in range(count):
        kind, _, off, addr, _, length, _, _ = struct.unpack_from("<IIQQQQQQ", b, start + i * size)
        if kind == 1:
            loads.append((addr, off, length))
        elif kind == 2:
            dynamic = (off, length)
    tags = [struct.unpack_from("<QQ", b, dynamic[0] + i) for i in range(0, dynamic[1], 16)] if dynamic else []
    names = [v for t, v in tags if t == 1]
    if not names:
        return []
    table = next(v for t, v in tags if t == 5)
    base = next(off + table - addr for addr, off, length in loads if addr <= table < addr + length)
    return [b[base + v:b.index(b"\0", base + v)].decode() for v in names]


class Base:
    def __init__(self, files: dict, python: str):
        self.files, self.home = files, f"usr/lib/python{python}/"
        self.program = f"usr/bin/python{python}"
        self.elf = {n: needed(b) for n, b in files.items() if isinstance(b, bytes) and b[:5] == b"\x7fELF\x02"}
        self.extensions = {Path(n).name.split(".")[0]: n for n in files if n.startswith(self.home + "lib-dynload/")}

    def find(self, module: str) -> str | None:
        p = self.home + module.replace(".", "/")
        return next((k for k in (p + ".py", p + "/__init__.py") if isinstance(self.files.get(k), bytes)), self.extensions.get(module))

    def imports(self, source: bytes, module: str, package: bool) -> set[str]:
        out = set()
        for x in ast.walk(ast.parse(LAZY.sub(rb"\1\2 ", source))):
            if isinstance(x, ast.Import):
                out |= {a.name for a in x.names}
            elif isinstance(x, ast.ImportFrom):
                name = x.module or ""
                if x.level:
                    parts = module.split(".") if package else module.split(".")[:-1]
                    name = ".".join([*parts[:len(parts) - x.level + 1], *([x.module] if x.module else [])])
                out |= {name, *(f"{name}.{a.name}" for a in x.names if self.find(f"{name}.{a.name}"))}
        return out - {""}

    def modules(self, roots: set[str]) -> tuple[set, list]:
        seen, todo, unread = set(), sorted(roots), []
        while todo:
            m = todo.pop()
            if m in seen:
                continue
            seen.add(m)
            if "." in m:
                todo.append(m.rpartition(".")[0])
            k = self.find(m)
            if k and k.endswith(".py"):
                try:
                    todo += self.imports(self.files[k], m, k.endswith("/__init__.py"))
                except (SyntaxError, ValueError):
                    unread.append(k)
        return seen, sorted(unread)

    def library(self, name: str) -> str | None:
        for folder in ("usr/lib/", "lib/", "lib64/", "usr/lib64/"):
            k = folder + name
            for _ in range(8):
                if isinstance(self.files.get(k), tuple):
                    k = os.path.normpath(os.path.join(os.path.dirname(k), self.files[k][1])).lstrip("/")
            if isinstance(self.files.get(k), bytes):
                return k
        return None

    def libraries(self, modules: set[str]) -> tuple[set, set]:
        todo, seen, missing = [self.program, *(self.extensions[m] for m in modules if m in self.extensions)], set(), set()
        while todo:
            k = todo.pop()
            if k in seen:
                continue
            seen.add(k)
            for n in self.elf[k]:
                f = self.library(n)
                if f:
                    todo.append(f)
                else:
                    missing.add(n)
        return seen, missing


def analyse(files: dict, source: bytes, *, module: str, library: str, python: str) -> dict:
    b = Base(files, python)
    if b.program not in b.elf or not b.find(module):
        raise SystemExit("refused: the interpreter or the module is not in the packages")

    def hit(roots: set[str]) -> dict:
        mods, unread = b.modules(roots)
        libs, missing = b.libraries(mods)
        names = sorted(m for m in mods if m.split(".")[0] in (module, "_" + module))
        return {"modules_followed": len(mods), "module_reached": names, "unread_files": unread,
                "library_reached": sorted(x for x in libs if Path(x).name.startswith(library)), "libraries_missing": sorted(missing)}
    direct = b.imports(source, "program", False)
    out = {"schema": SCHEMA, "program_sha256": hashlib.sha256(source).hexdigest(), "module": module, "library": library, "python": python,
           "program_imports": sorted(direct), "program_dynamic_words": [w for w in DYNAMIC if w in source.decode()],
           "linked_to_the_library": sorted(n for n, d in b.elf.items() if any(x.startswith(library) for x in d)),
           "startup_hooks": sorted(n for n in files if n.endswith((".pth", ".start", "pyvenv.cfg")) or re.search(r"(site|user)customize", n)),
           "site_packages": sorted({n.split("site-packages/")[1].split("/")[0] for n in files if "site-packages/" in n}),
           "elf_files": len(b.elf), "program": hit(direct | set(START)), "control": hit({module, *START})}
    p, c = out["program"], out["control"]
    out["control_found"] = bool(c["module_reached"] and c["library_reached"])
    out["reached"] = bool(p["module_reached"] or p["library_reached"])
    out["conclusive"] = bool(out["control_found"] and not (p["unread_files"] or p["libraries_missing"] or out["program_dynamic_words"]
                                                          or out["startup_hooks"] or out["site_packages"]))
    return out


def main(argv: list[str]) -> int:
    a = argparse.ArgumentParser()
    for x in ("--packages", "--program", "--module", "--library", "--python"):
        a.add_argument(x, required=True)
    a.add_argument("--output")
    n = a.parse_args(argv)
    files, packages = read_packages(Path(n.packages))
    r = {**analyse(files, Path(n.program).read_bytes(), module=n.module, library=n.library, python=n.python), "packages": packages}
    text = json.dumps(r, indent=1) + "\n"
    if n.output:
        Path(n.output).write_text(text)
    print(json.dumps({k: r[k] for k in ("reached", "conclusive", "control_found")}))
    return 0 if r["conclusive"] and not r["reached"] else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
