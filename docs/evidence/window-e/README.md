# Evidence for run window E (doc 102)

- `database-list.json`: the official list of vulnerability databases, as served on 2026-12-24 at about 10:53Z. The archive itself is not kept.
- `static-reach-sqlite.json`: result of `tools/evidence/static_reach.py` on the 35 packages of the base's signed list, with the SHA-256 of each package file. The packages are public files of the supplier and are not kept; nothing in them was executed.

The CVE and NVD records of the two High findings of SQLite, read at 10:58Z, are in `security/candidates/evidence/probe-b2/`.
