"""`docker` shim (backlog 0.3-03). Installed as `docker` first on PATH for pipeline steps, so the
upstream's few docker calls (C1: `docker kill` / `docker start payer-fhir-gateway` in
fhir/provider_api_check.py) reach a backend chosen by the platform, never an unintended target.

Only `kill`, `stop`, `start`, `restart` of a container **named in the map** are supported; every
other call, and every unmapped name, is refused: message `pdr-shim: refused: ...` on stderr, exit 2.
No silent skip.

Configuration (environment):
  PDR_SHIM_BACKEND  local | cloudrun | refuse (default refuse)
  PDR_SHIM_MAP      JSON {"<upstream container name>": "<local container | Cloud Run service>"}
  PDR_SHIM_DOCKER   local backend: path of the real docker binary
  PDR_PROJECT, PDR_REGION   cloudrun backend
  PDR_SHIM_PROFILE  default | s03 (ADR 0014: Cloud Run scaling waits for the operation and reads
                    the service back; anything else is refused)
Cloud Run mapping [H until an authenticated spike]: kill/stop -> manual scaling to 0 instances,
start -> 1, restart -> 0 then 1, through `PATCH services/<name>?updateMask=scaling` (Admin API v2).
Cloud SQL mapping (S-03 checks 6-7, fifth brief §7) [H until an authenticated spike]: a map value
`sql:<instance>` routes to the Cloud SQL Admin API: kill/stop -> `settings.activationPolicy=NEVER`,
start -> `ALWAYS`, restart -> `instances.restart`; each call waits for the returned operation to be
DONE (bounded), because upstream expects `docker stop/start` to return once the container stopped or
started. A map value `run:<service>` (or a bare name) routes to Cloud Run. Stopping and starting an
instance takes minutes and the instance bills while it runs: the failure check's timing differs
from a container stop; that difference is recorded, not hidden (equivalence class, doc 08).
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import urllib.request
from collections.abc import Callable

REFUSED = 2
VERBS = {"kill", "stop", "start", "restart"}
Transport = Callable[[str, str, dict, bytes | None], tuple[int, dict, bytes]]


class Refused(Exception):
    pass


def parse(argv: list[str]) -> tuple[str, str]:
    if not argv or argv[0] not in VERBS:
        raise Refused(f"docker {' '.join(argv[:2])}: only {sorted(VERBS)} are mapped")
    rest = argv[1:]
    if len(rest) != 1 or rest[0].startswith("-"):
        raise Refused(f"docker {argv[0]}: exactly one container name, no options")
    return argv[0], rest[0]


class LocalBackend:
    def __init__(self, mapping: dict, real_docker: str, runner=subprocess.run):
        self.mapping, self.real, self.runner = mapping, real_docker, runner

    def __call__(self, verb: str, name: str) -> int:
        if name not in self.mapping:
            raise Refused(f"container {name!r} is not in PDR_SHIM_MAP")
        return self.runner([self.real, verb, self.mapping[name]]).returncode


class CloudRunBackend:
    """`verify=True` (ADR 0014 prototype, proposed, off by default): wait for the PATCH's
    long-running operation to be done and read the service back; success only if the requested
    `manualInstanceCount` is shown. Without it, a 2xx PATCH is taken as success (previous
    behaviour, kept until ADR 0014 is decided)."""

    API = "https://run.googleapis.com/v2"

    def __init__(self, mapping: dict, project: str, region: str, transport: Transport, token: Callable[[], str],
                 verify: bool = False, sleep: Callable[[float], None] = None, timeout_s: float = 300,
                 poll_s: float = 3):
        import time
        self.mapping, self.project, self.region, self.transport, self.token = mapping, project, region, transport, token
        self.verify, self.sleep, self.timeout_s, self.poll_s = verify, sleep or time.sleep, timeout_s, poll_s

    def _get(self, url: str):
        st, _h, body = self.transport("GET", url, {"Authorization": f"Bearer {self.token()}"}, None)
        if st != 200:
            return st, None
        try:
            return st, json.loads(body or b"{}")
        except ValueError:
            return st, None

    def _scale(self, service: str, count: int) -> int:
        svc_url = f"{self.API}/projects/{self.project}/locations/{self.region}/services/{service}"
        body = json.dumps({"scaling": {"scalingMode": "MANUAL", "manualInstanceCount": count}}).encode()
        status, _, resp = self.transport("PATCH", svc_url + "?updateMask=scaling",
                                         {"Authorization": f"Bearer {self.token()}",
                                          "Content-Type": "application/json"}, body)
        if not 200 <= status < 300:
            return 1
        if not self.verify:
            return 0
        try:
            op = json.loads(resp or b"{}")["name"]
        except (ValueError, KeyError):
            return 1  # no operation to follow: outcome unknown, never reported as done
        waited = 0.0
        while True:
            st, doc = self._get(f"{self.API}/{op}")
            if st == 200 and doc is not None and doc.get("done"):
                if doc.get("error"):
                    return 1
                break
            if st not in (200, 429, 500, 502, 503, 504) or waited >= self.timeout_s:
                return 1
            self.sleep(self.poll_s)
            waited += self.poll_s
        st, doc = self._get(svc_url)
        if st != 200 or doc is None:
            return 1
        return 0 if (doc.get("scaling") or {}).get("manualInstanceCount", 0) == count else 1

    def __call__(self, verb: str, name: str) -> int:
        if name not in self.mapping:
            raise Refused(f"container {name!r} is not in PDR_SHIM_MAP")
        svc = self.mapping[name]
        if verb in ("kill", "stop"):
            return self._scale(svc, 0)
        if verb == "start":
            return self._scale(svc, 1)
        return self._scale(svc, 0) or self._scale(svc, 1)


class CloudSqlBackend:
    API = "https://sqladmin.googleapis.com/v1"

    def __init__(self, mapping: dict, project: str, transport: Transport, token: Callable[[], str],
                 sleep: Callable[[float], None] = None, timeout_s: float = 900, poll_s: float = 5):
        import time
        self.mapping, self.project, self.transport, self.token = mapping, project, transport, token
        self.sleep, self.timeout_s, self.poll_s = sleep or time.sleep, timeout_s, poll_s

    def _call(self, method: str, url: str, body: dict | None = None):
        headers = {"Authorization": f"Bearer {self.token()}"}
        data = None
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        return self.transport(method, url, headers, data)

    def _observed(self, instance: str, policy: str | None) -> int:
        """Post-condition (A-09 §9): read the instance; success only if it shows the requested
        activation policy (stop/start) or RUNNABLE (restart). An unreadable answer is a failure."""
        st, _h, body = self._call("GET", f"{self.API}/projects/{self.project}/instances/{instance}")
        if st != 200:
            return 1
        try:
            doc = json.loads(body or b"{}")
        except ValueError:
            return 1
        if policy is not None:
            return 0 if (doc.get("settings") or {}).get("activationPolicy") == policy else 1
        return 0 if doc.get("state") == "RUNNABLE" else 1

    def _wait(self, status: int, resp: bytes) -> int:
        if not 200 <= status < 300:
            return 1
        try:
            op = json.loads(resp or b"{}")["name"]
        except (ValueError, KeyError):
            return 1  # no operation to follow: the outcome is unknown, never reported as done
        waited = 0.0
        while waited <= self.timeout_s:
            st, _h, body = self._call("GET", f"{self.API}/projects/{self.project}/operations/{op}")
            if st == 200:
                doc = json.loads(body or b"{}")
                if doc.get("status") == "DONE":
                    return 1 if doc.get("error") else 0
            elif st not in (429, 500, 502, 503, 504):
                return 1
            self.sleep(self.poll_s)
            waited += self.poll_s
        return 1  # timed out: the step fails, the instance state is for reconciliation

    def _activation(self, instance: str, policy: str) -> int:
        url = f"{self.API}/projects/{self.project}/instances/{instance}"
        rc = self._wait(*self._call("PATCH", url, {"settings": {"activationPolicy": policy}})[::2])
        return rc or self._observed(instance, policy)

    def __call__(self, verb: str, name: str) -> int:
        inst = self.mapping[name]
        if verb in ("kill", "stop"):
            return self._activation(inst, "NEVER")
        if verb == "start":
            return self._activation(inst, "ALWAYS")
        url = f"{self.API}/projects/{self.project}/instances/{inst}/restart"
        rc = self._wait(*self._call("POST", url)[::2])
        return rc or self._observed(inst, None)


class RoutingBackend:
    """Routes each mapped name by its value's prefix: `sql:` Cloud SQL, `run:` or none Cloud Run."""

    def __init__(self, mapping: dict, run_backend_factory, sql_backend_factory):
        self.mapping = mapping
        self.run = run_backend_factory({k: v.split(":", 1)[-1] for k, v in mapping.items() if not v.startswith("sql:")})
        self.sql = sql_backend_factory({k: v[4:] for k, v in mapping.items() if v.startswith("sql:")})

    def __call__(self, verb: str, name: str) -> int:
        if name not in self.mapping:
            raise Refused(f"container {name!r} is not in PDR_SHIM_MAP")
        return (self.sql if self.mapping[name].startswith("sql:") else self.run)(verb, name)


def _metadata_token() -> str:  # pragma: no cover - only on GCP
    req = urllib.request.Request(
        "http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token",
        headers={"Metadata-Flavor": "Google"})
    with urllib.request.urlopen(req, timeout=5) as r:
        return json.load(r)["access_token"]


def _http(method, url, headers, body):  # pragma: no cover - only on GCP
    req = urllib.request.Request(url, data=body, method=method, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return r.status, dict(r.headers), r.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def backend_from_env(env: dict):
    kind = env.get("PDR_SHIM_BACKEND", "refuse")
    mapping = json.loads(env.get("PDR_SHIM_MAP", "{}"))
    if kind == "local":
        real = env.get("PDR_SHIM_DOCKER")
        if not real:
            raise Refused("local backend without PDR_SHIM_DOCKER")
        return LocalBackend(mapping, real)
    if kind == "cloudrun":
        profile = env.get("PDR_SHIM_PROFILE", "default")
        if profile not in ("default", "s03"):
            raise Refused(f"profile {profile!r}")
        verify = profile == "s03"
        return RoutingBackend(
            mapping,
            lambda m: CloudRunBackend(m, env["PDR_PROJECT"], env["PDR_REGION"], _http, _metadata_token, verify=verify),
            lambda m: CloudSqlBackend(m, env["PDR_PROJECT"], _http, _metadata_token))
    raise Refused(f"backend {kind!r}")


def main(argv: list[str], env: dict | None = None, backend=None) -> int:
    env = dict(os.environ) if env is None else env
    try:
        verb, name = parse(argv)
        be = backend if backend is not None else backend_from_env(env)
        return be(verb, name)
    except Refused as exc:
        print(f"pdr-shim: refused: {exc}", file=sys.stderr)
        return REFUSED


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
