"""tools/evidence/static_reach.py (doc 102): an import or a link to a library is found wherever it is, and doubt is not a "no"."""

from __future__ import annotations

import struct
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

from tools.evidence import static_reach as R  # noqa: E402

HOME, DYN = "usr/lib/python3.15/", "usr/lib/python3.15/lib-dynload/"


def elf(*names: str) -> bytes:
    """A minimal ELF header with these DT_NEEDED entries."""
    table = b"\0" + b"".join(n.encode() + b"\0" for n in names)
    at, tags = 1, []
    for n in names:
        tags.append((1, at))
        at += len(n) + 1
    size = 64 + 2 * 56
    dyn = b"".join(struct.pack("<QQ", *t) for t in [*tags, (5, size + 16 * (len(tags) + 2)), (0, 0)])
    total = size + len(dyn) + len(table)
    head = b"\x7fELF\x02\x01\x01".ljust(16, b"\0") + struct.pack("<HHIQQQIHHHHHH", 3, 62, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    return head + struct.pack("<IIQQQQQQ", 1, 4, 0, 0, 0, total, total, 1) + struct.pack("<IIQQQQQQ", 2, 4, size, size, size, len(dyn), len(dyn), 1) + dyn + table


def base(**more) -> dict:
    f = {"usr/bin/python3.15": elf("libpython.so"), "usr/lib/libpython.so": elf(), "usr/lib/libsqlite3.so.0": ("link", "libsqlite3.so.3"), "usr/lib/libsqlite3.so.3": elf(),
         "usr/lib/libmid.so": elf("libsqlite3.so.0"), DYN + "_sqlite3.so": elf("libsqlite3.so.0"), DYN + "_other.so": elf("libmid.so"),
         HOME + "sqlite3/__init__.py": b"from sqlite3.dbapi2 import *", HOME + "sqlite3/dbapi2.py": b"from _sqlite3 import *", HOME + "json.py": b"import re",
         HOME + "far.py": b"def never():\n    import near", HOME + "near.py": b"lazy import sqlite3\n", HOME + "rel/__init__.py": b"from . import a", HOME + "rel/a.py": b"from ..far import never"}
    return {**f, **{k.replace("__", "/"): v for k, v in more.items()}}


def run(source: str, files: dict | None = None) -> tuple:
    r = R.analyse(files or base(), source.encode(), module="sqlite3", library="libsqlite3.so", python="3.15")
    return r["reached"], r["conclusive"]


class Reach(unittest.TestCase):
    def test_01_not_reached(self):
        self.assertEqual(run("import json, os"), (False, True))

    def test_02_found_directly_in_a_function_lazily_and_through_others(self):
        for s in ("import sqlite3", "def f():\n    import sqlite3", "lazy import sqlite3", "from sqlite3 import connect", "import _sqlite3", "import near", "import far", "import rel"):
            self.assertTrue(run(s)[0], s)

    def test_03_found_by_the_link_alone(self):
        self.assertEqual(run("import _other"), (True, True))
        self.assertTrue(run("import json", base(**{"usr/bin/python3.15": elf("libmid.so")}))[0])

    def test_04_doubt_is_not_a_no(self):
        for s, files in (("import json", base(**{HOME + "json.py": b"import ("})), ("import json", base(**{HOME + "site-packages/x.pth": b"import sqlite3"})),
                         ("import json", base(**{"usr/lib/libpython.so": elf("libabsent.so")})), ("import json", base(**{HOME + "site-packages/pkg/__init__.py": b""})),
                         ("import json\n__import__('sql' + 'ite3')", None), ("import json, ctypes", None)):
            self.assertFalse(run(s, files)[1], s)

    def test_05_without_the_module_there_is_no_answer(self):
        files = {k: v for k, v in base().items() if "sqlite3/" not in k and "_sqlite3" not in k}
        with self.assertRaises(SystemExit):
            run("import json", files)
        broken = base(**{DYN + "_sqlite3.so": elf()})  # the control does not reach the library
        self.assertEqual(run("import json", broken), (False, False))


if __name__ == "__main__":
    unittest.main()
