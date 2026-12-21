"""Probe B2 (doc 63): the minimal synthetic candidate for the V1/V2 validation of the approval path.

No third-party payload and no input: it reports what the isolated run looks like from inside and exits 0 only when
the expected restrictions hold (non-root, image files not writable, no network route). Standard library only.
"""

import json
import os
import socket
import sys


def checks() -> dict:
    out = {"non_root": os.geteuid() != 0}
    try:
        with open("/opt/probe/write-test", "w") as f:
            f.write("x")
        out["image_not_writable"] = False
    except OSError:
        out["image_not_writable"] = True
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.settimeout(2)
    try:
        s.connect(("192.0.2.1", 9))  # TEST-NET-1: never routable; with --network=none there is no route at all
        out["no_network"] = False
    except OSError:
        out["no_network"] = True
    finally:
        s.close()
    return out


def main() -> int:
    c = checks()
    ok = all(c.values())
    print(json.dumps({"probe": "pdr-probe-b2", "version": 1, "checks": c, "ok": ok}, sort_keys=True))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
