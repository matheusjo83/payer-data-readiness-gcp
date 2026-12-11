"""Spike S-04 (ADR 0013, proposed): the lease `Store` protocol on Firestore, offline.

Why: on GCS every lease writer holds `storage.objects.delete` (an overwrite needs it, threat
T-18). In Firestore, a write conditioned on `currentDocument.exists=false` needs only
`datastore.entities.create`, one conditioned on `currentDocument.updateTime` only
`datastore.entities.update`, and deleting needs `datastore.entities.delete` [D: Firestore IAM,
"Security for server client libraries"]. Holders can therefore be granted create, update and get
**without delete**, so a holder identity cannot delete the lease; it can still overwrite it.

Mapping onto the protocol (same `Lease` code, unchanged):
- generation token = the document's `updateTime` (opaque string; "0" means "must not exist");
- `get`  -> GET  .../documents/<key>                      (body in field `body`)
- `put`  -> PATCH .../documents/<key>?currentDocument.exists=false            when token is "0"
            PATCH .../documents/<key>?currentDocument.updateTime=<token>       otherwise
- `previous` -> None: Firestore keeps no versions; deletion is prevented by IAM instead of
  reconstructed from history (to be shown at G-08 with a denied delete).
Never issues DELETE (tests assert it).

Status codes for failed preconditions [H, to verify at G-08]: 409 (ALREADY_EXISTS) for
`exists=false`, 400 with FAILED_PRECONDITION for a stale `updateTime`, 404 for a missing document
with `updateTime`. All three map to PreconditionFailed/NotFound, which the lease treats as "another
writer won"; any other status is Unavailable (outcome unknown, fail closed).
"""

from __future__ import annotations

import json
from collections.abc import Callable
from urllib.parse import quote, urlencode

from .lease import NotFound, PreconditionFailed, Transport, Unavailable


class FirestoreStore:
    API = "https://firestore.googleapis.com/v1"

    def __init__(self, project: str, database: str, transport: Transport, token: Callable[[], str]):
        self.base = f"{self.API}/projects/{quote(project, safe='')}/databases/{quote(database, safe='')}/documents"
        self.transport, self.token = transport, token

    def _url(self, key: str, query: dict | None = None) -> str:
        if key.count("/") != 1:
            raise ValueError("lease keys are collection/document")
        coll, doc = key.split("/")
        url = f"{self.base}/{quote(coll, safe='')}/{quote(doc, safe='')}"
        return f"{url}?{urlencode(query)}" if query else url

    def _call(self, method: str, url: str, body: bytes | None = None):
        headers = {"Authorization": f"Bearer {self.token()}"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        try:
            return self.transport(method, url, headers, body)
        except (OSError, TimeoutError) as exc:
            raise Unavailable(f"{type(exc).__name__}: {exc}"[:300]) from exc

    @staticmethod
    def _classify(status: int, body: bytes) -> Exception:
        text = body.decode(errors="replace") if body else ""
        if status == 409 or (status == 400 and "FAILED_PRECONDITION" in text):
            return PreconditionFailed(status)
        if status == 404:
            return NotFound(404)
        return Unavailable(f"HTTP {status}")

    def get(self, key: str):
        status, _h, body = self._call("GET", self._url(key))
        if status == 404:
            return None
        if status != 200:
            raise self._classify(status, body)
        try:
            doc = json.loads(body)
            return doc["fields"]["body"]["stringValue"].encode(), doc["updateTime"]
        except (ValueError, KeyError) as exc:
            raise Unavailable("document without body or updateTime") from exc

    def put(self, key: str, body: bytes, *, if_generation_match: str) -> str:
        if not if_generation_match:
            raise ValueError("lease writes are always conditional")
        cond = {"currentDocument.exists": "false"} if if_generation_match == "0" else \
            {"currentDocument.updateTime": if_generation_match}
        payload = json.dumps({"fields": {"body": {"stringValue": body.decode()}}}).encode()
        status, _h, resp = self._call("PATCH", self._url(key, cond), payload)
        if status != 200:
            raise self._classify(status, resp)
        try:
            return json.loads(resp)["updateTime"]
        except (ValueError, KeyError) as exc:
            raise Unavailable("write response without updateTime") from exc

    def previous(self, key: str) -> bytes | None:  # noqa: ARG002 - protocol method
        return None
