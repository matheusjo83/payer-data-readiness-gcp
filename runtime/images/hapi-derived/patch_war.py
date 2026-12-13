"""Patch-level Tomcat swap inside HAPI's Spring Boot WAR (A-11 §5.3). Build-stage tool only.

Replaces exactly the three `tomcat-embed-*` jars of one version with the given jars of a newer
patch release of the **same** minor line, and the matching `WEB-INF/classpath.idx` lines. Every
other entry is copied unchanged (order, compression, timestamps). Nested jars are written STORED,
as Spring Boot's loader requires. Refuses anything else: a different minor line, a missing jar,
an unexpected extra tomcat jar.

    python3 -I patch_war.py <in.war> <out.war> <old-version> <new-version> <dir with new jars>
"""

import sys
import zipfile
from pathlib import Path

ARTIFACTS = ("tomcat-embed-core", "tomcat-embed-el", "tomcat-embed-websocket")


def main(src, dst, old, new, jars) -> int:
    if old.rsplit(".", 1)[0] != new.rsplit(".", 1)[0]:
        raise SystemExit("refused: not the same minor line")
    swap = {f"WEB-INF/lib/{a}-{old}.jar": (f"WEB-INF/lib/{a}-{new}.jar", Path(jars) / f"{a}-{new}.jar") for a in ARTIFACTS}
    zin = zipfile.ZipFile(src)
    names = zin.namelist()
    if not set(swap) <= set(names):
        raise SystemExit("refused: expected tomcat jars not found")
    if any("tomcat" in n and n.endswith(".jar") and n not in swap for n in names):
        raise SystemExit("refused: unexpected tomcat jar")
    with zipfile.ZipFile(dst, "w") as zout:
        for info in zin.infolist():
            if info.filename in swap:
                name, path = swap[info.filename]
                ni = zipfile.ZipInfo(name, date_time=info.date_time)
                ni.compress_type, ni.external_attr = zipfile.ZIP_STORED, info.external_attr
                zout.writestr(ni, path.read_bytes())
                continue
            data = zin.read(info.filename)
            if info.filename == "WEB-INF/classpath.idx":
                for a in ARTIFACTS:
                    data = data.replace(f"{a}-{old}.jar".encode(), f"{a}-{new}.jar".encode())
            zout.writestr(info, data, compress_type=info.compress_type)
    print(f"swapped {len(swap)} jars {old} -> {new}")
    return 0


if __name__ == "__main__":
    sys.exit(main(*sys.argv[1:]))
