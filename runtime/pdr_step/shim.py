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
Cloud Run mapping [H until an authenticated spike]: kill/stop -> manual scaling to 0 instances,
start -> 1, restart -> 0 then 1, through `PATCH services/<name>?updateMask=scaling` (Admin API v2).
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
    API = "https://run.googleapis.com/v2"

    def __init__(self, mapping: dict, project: str, region: str, transport: Transport, token: Callable[[], str]):
        self.mapping, self.project, self.region, self.transport, self.token = mapping, project, region, transport, token

    def _scale(self, service: str, count: int) -> int:
        url = (f"{self.API}/projects/{self.project}/locations/{self.region}/services/{service}"
               "?updateMask=scaling")
        body = json.dumps({"scaling": {"scalingMode": "MANUAL", "manualInstanceCount": count}}).encode()
        status, _, _ = self.transport("PATCH", url, {"Authorization": f"Bearer {self.token()}",
                                                      "Content-Type": "application/json"}, body)
        return 0 if 200 <= status < 300 else 1

    def __call__(self, verb: str, name: str) -> int:
        if name not in self.mapping:
            raise Refused(f"container {name!r} is not in PDR_SHIM_MAP")
        svc = self.mapping[name]
        if verb in ("kill", "stop"):
            return self._scale(svc, 0)
        if verb == "start":
            return self._scale(svc, 1)
        return self._scale(svc, 0) or self._scale(svc, 1)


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
        return CloudRunBackend(mapping, env["PDR_PROJECT"], env["PDR_REGION"], _http, _metadata_token)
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
