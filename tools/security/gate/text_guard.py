"""What must happen to a text before any part of it is removed (doc 98, N12). pdr: security-relevant

The shared sanitizer recognizes a secret by what surrounds it. Its time also grows with the square of a line's length, so long lines are
removed before it runs, and a long stream is kept only in part. Removing a piece can take away the very thing that made the rest
recognizable: the first line of a private key, or the label of a value. So the secrets that go over several lines are replaced here first,
in linear time, and what comes after a cut is judged with what was known at the cut. Used for the error text of the gate's tools and for the
output of the container. A text without a cut and without a long line is returned as it is.
"""

from __future__ import annotations

import contextlib
import json
import re
import signal
import threading

from tools.security import evidence_sanitizer as ES

MAX_LINE = 1000  # characters
GONE = "<redacted-credential>"
_LABEL = r"(?:x-registry-auth|authorization|auth|identitytoken|registrytoken|password|secret|token)"
AUTH_VALUE = re.compile(rf"(?i)(\"?{_LABEL}\"?\s*[:=]\s*)(?:(?:basic|bearer)\s+)?\"?[^\s\",}}]+\"?")
_LABEL_LAST = re.compile(rf"(?i){_LABEL}\"?\s*(?:[:=]\s*(?:basic|bearer)?\s*\"?)?\Z")
_PEM = next(rx for kind, rx in ES.CREDENTIALS if kind == "pem private key")
_PEM_REST = re.compile(r"\A.*-----END [A-Z ]*PRIVATE KEY-----", re.S)
_MARK = re.compile(rb"-----(BEGIN|END) [A-Z ]{0,64}PRIVATE KEY-----")
CONTEXT = 256  # bytes remembered before a cut


class TooSlow(RuntimeError):
    pass


@contextlib.contextmanager
def time_limit(seconds: float):
    """Interrupts the block, a regular expression included. Only the main thread can; elsewhere the limits of size stand alone."""
    if threading.current_thread() is not threading.main_thread():
        yield
        return

    def stop(signum, frame):
        raise TooSlow
    old = signal.signal(signal.SIGALRM, stop)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def sanitizer(secrets: list[str]) -> ES.EvidenceSanitizer:
    """Knows each secret whole and also each of its lines."""
    return ES.EvidenceSanitizer([x for v in secrets for x in (v, *v.splitlines())])


def pass_over(before: bytes, key_open: bool, data: bytes) -> tuple[bytes, bool]:
    """The state after `data` was dropped: its last bytes, and whether a private key had begun and not ended."""
    data = before + data
    for m in _MARK.finditer(data):
        key_open = m[1] == b"BEGIN"
    return data[-CONTEXT:], key_open


def after_cut(tail: str, before: str, key_open: bool) -> str:
    """The text after a cut, without what only the dropped part could explain."""
    s = _PEM.sub(GONE, tail)
    rest = _PEM_REST.sub(GONE, s)
    if key_open and rest == s:
        return "<the rest of a private key not shown>"
    if _LABEL_LAST.search(before):
        rest = re.sub(r"\A(\s*)[^\n]+", rf"\1{GONE}", rest)
    return rest


def is_part_of_json(s: str) -> bool:
    """One JSON text over several lines: with a part missing, its fields can no longer be judged by their names."""
    if s.lstrip()[:1] not in ("{", "["):
        return False
    try:
        json.loads(s.lstrip().split("\n", 1)[0])
        return False  # the first line is complete by itself: lines of JSON, not one text
    except (ValueError, RecursionError):
        return True


def without_long_lines(s: str) -> tuple[str, int]:
    """(text, how many lines were removed), each with its size stated."""
    if all(len(x) <= MAX_LINE for x in s.split("\n")):
        return s, 0
    if is_part_of_json(s):
        return f"<text of {len(s)} characters with long lines not shown>", 1
    lines = AUTH_VALUE.sub(rf"\1{GONE}", _PEM.sub(GONE, s)).split("\n")
    return "\n".join(x if len(x) <= MAX_LINE else f"<line of {len(x)} characters not shown>" for x in lines), sum(len(x) > MAX_LINE for x in lines)
