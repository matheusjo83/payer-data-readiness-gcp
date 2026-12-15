"""Entry of the installed protected verifier (A24A-SIGN.2, item C; doc 48 §3). pdr: security-relevant

Run only as `<pinned interpreter> -I -S -E <bundle>/tools/security/gate/verifier_entry.py` with the JSON request on
stdin. Only the bundle root is put in `sys.path`; `verifier.self_check` then refuses any foreign path or module.
"""

import os
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
sys.path[:] = [ROOT] + [p for p in sys.path if p and p != ROOT and not p.startswith(os.getcwd() + os.sep) and p != os.getcwd()]

from tools.security.gate import verifier  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(verifier.main(ROOT))
