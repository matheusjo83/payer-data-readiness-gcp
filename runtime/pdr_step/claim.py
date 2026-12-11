"""Step claims: application-level prevention of duplicate step executions (fifth brief §8).

Why: Workflows' Cloud Run connector retries a `jobs.run` POST on 429/503/connection errors by itself,
and `RunJobRequest` has no idempotency key [D, doc 10 §2.1], so one workflow step can start **two
executions** of the same job. The workflow's reconciliation detects that afterwards; this claim
prevents the second execution from repeating the step's side effects.

Protocol: before running, `pdr-step` creates `claims/<intent id>.json` with a create-only
condition (GCS `ifGenerationMatch=0`, Firestore `exists=false`, a local file `O_EXCL`). Exactly one
execution wins; every other execution of the same intent id runs nothing and exits 4
(DUPLICATE), with the winner's claim in its result file. The winner records the outcome in the
claim (conditional on its own write). A claim left `running` by an execution that died is never
taken over automatically: it is `needs_reconciliation` (operator or the workflow's reconcile
step decides), matching A-07 (no automatic re-execution on ambiguity).

Limits (stated, not hidden): the claim prevents a duplicate only among executions that share the
claim store and the same `PDR_INTENT_ID`; it is not exactly-once (an execution can die after its
side effects and before recording the outcome; the claim then stays `running`); upstream steps
are not transactional, so an interrupted step may have partial effects that reconciliation must
inspect. Effects outside the step (a Cloud Run API call by the shim) are covered by the same claim
only because they run inside the step.
"""

from __future__ import annotations

import json
import os
from pathlib import Path

CLAIMED, DUPLICATE = "claimed", "duplicate"


class FileClaims:
    """Local backend (benchmark, tests): one file per intent, created with O_EXCL."""

    def __init__(self, root: Path):
        self.root = Path(root)

    def _path(self, intent_id: str) -> Path:
        safe = intent_id.replace("/", "__")
        if not safe or ".." in safe or safe.startswith("."):
            raise ValueError("invalid intent id")
        return self.root / f"{safe}.json"

    def claim(self, intent_id: str, record: dict) -> tuple[str, dict]:
        self.root.mkdir(parents=True, exist_ok=True)
        p = self._path(intent_id)
        try:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o644)
        except FileExistsError:
            return DUPLICATE, json.loads(p.read_text() or "{}")
        with os.fdopen(fd, "w") as fh:
            json.dump(record, fh, sort_keys=True)
        return CLAIMED, record

    def finish(self, intent_id: str, record: dict) -> None:
        p = self._path(intent_id)
        tmp = p.with_suffix(".tmp")
        tmp.write_text(json.dumps(record, sort_keys=True))
        tmp.replace(p)


class StoreClaims:
    """Cloud backend over the lease `Store` protocol (GCS or Firestore, same preconditions as the
    lease): create-only claim, outcome written conditional on the claim's own generation."""

    def __init__(self, store, prefix: str = "claims"):
        self.store, self.prefix, self._gen = store, prefix, {}

    def _key(self, intent_id: str) -> str:
        return f"{self.prefix}/{intent_id.replace('/', '__')}.json"

    def claim(self, intent_id: str, record: dict) -> tuple[str, dict]:
        from pdr_lifecycle.lease import PreconditionFailed
        key = self._key(intent_id)
        try:
            self._gen[intent_id] = self.store.put(key, json.dumps(record, sort_keys=True).encode(), if_generation_match="0")
            return CLAIMED, record
        except PreconditionFailed:
            got = self.store.get(key)
            return DUPLICATE, json.loads(got[0]) if got else {}

    def finish(self, intent_id: str, record: dict) -> None:
        self.store.put(self._key(intent_id), json.dumps(record, sort_keys=True).encode(),
                       if_generation_match=self._gen[intent_id])
