"""Incomplete multipart uploads: identification and safe abort on Cloud Storage (A-10 §7).

S-01 (doc 28 §9) found 48 incomplete XML-API multipart uploads after two failed statements:
DuckDB starts a multipart upload even for small files and does not abort it when the statement
fails. Their parts are billed as storage until aborted [D]. A bucket lifecycle rule
(`AbortIncompleteMultipartUpload`, age condition in days) is only a backstop: this module is the
explicit cleanup, used by the campaign cleanup and by the step wrapper after a failed statement.
The watchdog only **reports** stale uploads of expired campaigns and lets cleanup act (doc 11:
the watchdog never deletes data paths itself).

Safety rules:
- scope: only keys under the given campaign prefix (`campaigns/<deployment>/`), never under a
  protected prefix (state, registry, leases, evidence), never in another bucket;
- liveness: an upload initiated less than `max_runtime_s + clock_skew_s` ago may belong to a
  running statement and is **skipped** (reported as active), whatever else is known;
- `require_campaign_inactive`: with a live campaign lease the caller passes False only for the
  step wrapper's own failed-statement prefix, never for the whole campaign;
- budget: at most `max_aborts` per run; the rest is left for the next run (reported, and the run
  is not `complete`). Above the limit, cleanup runs again (each run re-lists); a bucket is deleted
  only after a run reports `complete`;
- an intent is journaled before each abort; 404 means already gone (done); 429/5xx are retried
  with bounded backoff; 403 and other errors are recorded and the run continues with the next;
- reconciliation: after the aborts the prefix is listed again; anything left is reported.
Listing is paginated (`key-marker`, `upload-id-marker`, `IsTruncated`).
"""

from __future__ import annotations

import datetime as dt
import re
import time
import urllib.parse
from dataclasses import dataclass, field
from typing import Callable

XML_API = "https://storage.googleapis.com"
PROTECTED = ("state/", "registry/", "leases/", "lease-genesis/", "evidence/", "claims/")
# (method, url) -> (status, body bytes)
Transport = Callable[[str, str], tuple[int, bytes]]


@dataclass(frozen=True)
class Upload:
    key: str
    upload_id: str
    initiated: dt.datetime


@dataclass
class Report:
    listed: int = 0
    pages: int = 0
    out_of_scope: int = 0
    active: list = field(default_factory=list)
    aborted: list = field(default_factory=list)
    already_gone: list = field(default_factory=list)
    failed: list = field(default_factory=list)
    deferred: list = field(default_factory=list)
    remaining_after: int | None = None
    requests: int = 0

    @property
    def complete(self) -> bool:
        """True only when nothing is left: no active, failed or deferred upload and an empty
        reconciliation listing. Hitting `max_aborts` is never complete: the bucket stays and the
        next run continues (A-11 §9)."""
        return (not self.active and not self.failed and not self.deferred and self.remaining_after == 0)

    def as_dict(self) -> dict:
        d = {k: (len(v) if isinstance(v, list) else v) for k, v in self.__dict__.items()}
        d["complete"] = self.complete
        return d


def _tag(block: str, name: str) -> str:
    m = re.search(rf"<{name}>(.*?)</{name}>", block, re.S)
    return m.group(1) if m else ""


def list_uploads(transport: Transport, bucket: str, prefix: str, page_size: int = 1000,
                 report: Report | None = None) -> list[Upload]:
    out, key_m, id_m = [], "", ""
    while True:
        q = {"uploads": "", "prefix": prefix, "max-uploads": str(page_size)}
        if key_m:
            q["key-marker"], q["upload-id-marker"] = key_m, id_m
        status, body = transport("GET", f"{XML_API}/{bucket}?{urllib.parse.urlencode(q)}")
        if report:
            report.requests += 1
            report.pages += 1
        if status != 200:
            raise RuntimeError(f"ListMultipartUploads HTTP {status}")
        text = body.decode("utf-8", "replace")
        for block in re.findall(r"<Upload>(.*?)</Upload>", text, re.S):
            out.append(Upload(_tag(block, "Key"), _tag(block, "UploadId"),
                              dt.datetime.fromisoformat(_tag(block, "Initiated").replace("Z", "+00:00"))))
        if _tag(text, "IsTruncated").lower() != "true":
            return out
        key_m, id_m = _tag(text, "NextKeyMarker"), _tag(text, "NextUploadIdMarker")
        if not key_m:
            raise RuntimeError("truncated listing without a next marker")


def clean(transport: Transport, bucket: str, prefix: str, *, now: dt.datetime, max_runtime_s: float,
          journal: Callable[[dict], None], campaign_inactive: bool, require_campaign_inactive: bool = True,
          clock_skew_s: float = 120, max_aborts: int = 500, retries: int = 3,
          sleep: Callable[[float], None] = time.sleep) -> Report:
    if not prefix or not prefix.endswith("/") or prefix.startswith(PROTECTED) or ".." in prefix:
        raise ValueError("prefix must be a campaign prefix ending in '/', never protected")
    if require_campaign_inactive and not campaign_inactive:
        raise RuntimeError("campaign still active: only the step wrapper may clean its own failed-statement prefix")
    rep = Report()
    uploads = list_uploads(transport, bucket, prefix, report=rep)
    rep.listed = len(uploads)
    cutoff = now - dt.timedelta(seconds=max_runtime_s + clock_skew_s)
    for u in uploads:
        if not u.key.startswith(prefix) or u.key.startswith(PROTECTED):
            rep.out_of_scope += 1
            continue
        if u.initiated > cutoff:
            rep.active.append(u.key)
            continue
        if len(rep.aborted) + len(rep.failed) >= max_aborts:
            rep.deferred.append(u.key)
            continue
        journal({"action": "abort-multipart", "bucket": bucket, "key": u.key, "upload_id": u.upload_id,
                 "initiated": u.initiated.isoformat(), "at": now.isoformat()})
        url = f"{XML_API}/{bucket}/{urllib.parse.quote(u.key)}?uploadId={urllib.parse.quote(u.upload_id)}"
        for attempt in range(retries + 1):
            status, _ = transport("DELETE", url)
            rep.requests += 1
            if status in (200, 204):
                rep.aborted.append(u.key)
                break
            if status == 404:
                rep.already_gone.append(u.key)
                break
            if status in (429, 500, 502, 503, 504) and attempt < retries:
                sleep(min(30.0, 2.0 ** attempt))
                continue
            rep.failed.append((u.key, status))
            break
    rep.remaining_after = len([u for u in list_uploads(transport, bucket, prefix, report=rep)
                               if u.initiated <= cutoff])
    return rep


def stale_report(transport: Transport, bucket: str, prefix: str, *, now: dt.datetime,
                 max_runtime_s: float, clock_skew_s: float = 120) -> dict:
    """Watchdog view: list only, never abort. Counts uploads older than the liveness bound."""
    rep = Report()
    ups = list_uploads(transport, bucket, prefix, report=rep)
    cutoff = now - dt.timedelta(seconds=max_runtime_s + clock_skew_s)
    stale = [u for u in ups if u.initiated <= cutoff]
    oldest = min((u.initiated for u in stale), default=None)
    return {"bucket": bucket, "prefix": prefix, "listed": len(ups), "stale": len(stale),
            "oldest_stale": oldest.isoformat() if oldest else None, "action": "report-only"}


def estimate(uploads: int, parts_per_upload: int, part_mib: float, hours_until_abort: float,
             prices: dict) -> dict:
    """Gross list-price estimate [E] of leaving uploads versus aborting them.

    `prices`: values of `cost/prices.us-central1.json` (`gcs_standard_gib_hour`, `gcs_class_a_per_1000`).
    Listing costs one class A operation per 1 000 uploads (pagination); each abort is one request
    (priced here as class A to stay conservative; the price list may classify it otherwise [P]).
    """
    gib = uploads * parts_per_upload * part_mib / 1024
    storage = gib * prices["gcs_standard_gib_hour"] * hours_until_abort
    ops = (uploads + -(-uploads // 1000)) * prices["gcs_class_a_per_1000"] / 1000
    return {"parts_gib": round(gib, 3), "storage_until_abort_usd": round(storage, 6),
            "list_and_abort_requests_usd": round(ops, 6), "label": "estimate"}
