"""Exact OCI identity of what the daemon would run (A24A-SIGN.2, item B, B4; doc 48 §5). pdr: security-relevant

Identities, kept distinct: **image ID** (what Docker reports: the config digest with the classic image store,
the top index or manifest digest with the containerd image store), **index digest**, **manifest digest**,
**config digest**, **layer digests** (`rootfs.diff_ids`), **platform** (os/architecture/variant).

Source: the Engine API over the local socket (`/var/run/docker.sock`, fixed; `DOCKER_HOST` and every other
environment variable are ignored), read-only `GET /version` and `GET /images/{id}/json?manifests=1`. No pull,
no run, no CLI and no `docker image inspect --platform` (its availability depends on the CLI version). The
`Manifests` field of the inspect response exists from API 1.48 (containerd image store); its presence is
checked in the response itself, not assumed from the version.

`resolve(doc, ...)` decides, for an authorized (image ID, manifest, config, platform, layers):
- containerd store, image ID = index digest: exactly one `Kind: image` manifest for the exact platform, locally
  `Available`, whose digest is the authorized manifest. None: `manifest_absent`; more than one:
  `identity_ambiguous`. The config and layers are bound by the manifest digest (content addressing) and were
  verified blob by blob by SG3 on the saved archive, whose record the authorization binds (B1); when the
  inspect view is of the authorized platform, `RootFS.Layers` must equal the authorized layers;
- containerd store, image ID = manifest digest (single-platform): the ID must be the authorized manifest;
- classic store (no `Descriptor`): the image ID is the config digest and must equal the authorized config; the
  manifest is confirmed only when a `RepoDigests` entry names the authorized manifest digest, otherwise
  `manifest_unverifiable` (local builds have none);
- API without `Manifests` for an index, unexpected shapes, an ID that differs: `manifest_unverifiable` or
  `identity_mismatch`.

Execution uses the image ID with `--platform <authorized>` and `--pull=never`; for an index the daemon selects
the one manifest verified above. Limits: the daemon is trusted; between this check and the start of the
container the daemon could act differently (no API offers an atomic "check and run"); SG5 re-reads the identity
just before returning, which narrows but does not close that window.
"""

from __future__ import annotations

import http.client
import json
import re
import socket
import urllib.parse

DOCKER_SOCKET = "/var/run/docker.sock"
MIN_API = (1, 48)
MAX_RESPONSE = 4 << 20
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")
_INDEX = ("application/vnd.oci.image.index.v1+json", "application/vnd.docker.distribution.manifest.list.v2+json")
_MANIFEST = ("application/vnd.oci.image.manifest.v1+json", "application/vnd.docker.distribution.manifest.v2+json")


class ResolveError(RuntimeError):
    def __init__(self, code: str, detail: str = ""):
        self.code = code
        super().__init__(f"{code}: {detail}" if detail else code)


def _plat(p: dict | None) -> tuple:
    p = p or {}
    return (p.get("os") or None, p.get("architecture") or None, p.get("variant") or None)


def api_tuple(v: str) -> tuple[int, int]:
    m = re.match(r"^([0-9]{1,3})\.([0-9]{1,3})$", str(v or ""))
    if not m:
        raise ResolveError("manifest_unverifiable", "API version unreadable")
    return int(m.group(1)), int(m.group(2))


def resolve(doc: dict, *, image_id: str, manifest_digest: str, config_digest: str, platform: dict, layers: list[str] | None,
            api_version: str) -> dict:
    """Identity the daemon holds for `image_id` and `platform`, checked against the authorized values."""
    if api_tuple(api_version) < MIN_API:
        raise ResolveError("manifest_unverifiable", f"API {api_version} older than {MIN_API[0]}.{MIN_API[1]}")
    if not isinstance(doc, dict) or doc.get("Id") != image_id or not _DIGEST.match(image_id):
        raise ResolveError("identity_mismatch", "the daemon reports another image ID")
    want = _plat(platform)
    view = (doc.get("Os"), doc.get("Architecture"), doc.get("Variant") or None)
    desc = doc.get("Descriptor")
    out = {"image_id": image_id, "platform": "/".join(x for x in want if x)}
    if isinstance(desc, dict) and desc.get("digest") == image_id:
        mt = desc.get("mediaType")
        if mt in _INDEX:
            mans = doc.get("Manifests")
            if not isinstance(mans, list):
                raise ResolveError("manifest_unverifiable", "the API did not list the index manifests")
            cands = [m for m in mans if isinstance(m, dict) and m.get("Kind") == "image"
                     and _plat((m.get("Descriptor") or {}).get("platform")) == want]
            if not cands:
                raise ResolveError("manifest_absent", "no manifest for the authorized platform")
            if len(cands) > 1:
                raise ResolveError("identity_ambiguous", "more than one manifest for the authorized platform")
            m = cands[0]
            got = (m.get("Descriptor") or {}).get("digest")
            if got != m.get("ID") or not _DIGEST.match(str(got)):
                raise ResolveError("identity_ambiguous", "manifest descriptor and ID differ")
            if m.get("Available") is not True:
                raise ResolveError("manifest_absent", "the manifest for the platform is not available locally")
            if got != manifest_digest:
                raise ResolveError("manifest_mismatch")
            out.update(store="containerd", index_digest=image_id, manifest_digest=got, config_digest="bound by the manifest digest")
        elif mt in _MANIFEST:
            if image_id != manifest_digest:
                raise ResolveError("manifest_mismatch")
            if view != want:
                raise ResolveError("platform_mismatch")
            out.update(store="containerd", index_digest=None, manifest_digest=image_id, config_digest="bound by the manifest digest")
        else:
            raise ResolveError("manifest_unverifiable", "unknown descriptor media type")
    elif desc is None:
        if image_id != config_digest:
            raise ResolveError("config_mismatch", "classic store: the image ID is the config digest")
        if view != want:
            raise ResolveError("platform_mismatch")
        repo = {str(x).rsplit("@", 1)[-1] for x in doc.get("RepoDigests") or [] if "@" in str(x)}
        if manifest_digest not in repo:
            raise ResolveError("manifest_unverifiable", "classic store without a repository digest for the manifest")
        out.update(store="classic", index_digest=None, manifest_digest=manifest_digest, config_digest=config_digest)
    else:
        raise ResolveError("identity_mismatch", "descriptor digest differs from the image ID")
    if layers is not None:
        root = (doc.get("RootFS") or {}).get("Layers")
        if view == want:
            if root != layers:
                raise ResolveError("layers_mismatch")
            out["layers"] = "equal to the authorized diff_ids"
        else:
            out["layers"] = "bound by the manifest digest (inspect view is another platform)"
    return out


class _UnixConnection(http.client.HTTPConnection):
    def __init__(self, path: str, timeout: float):
        super().__init__("localhost", timeout=timeout)
        self._path = path

    def connect(self):
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.settimeout(self.timeout)
        s.connect(self._path)
        self.sock = s


class EngineAPI:
    """Read-only client of the local Engine API (two GET requests; nothing else is ever sent)."""

    def __init__(self, socket_path: str = DOCKER_SOCKET, timeout: float = 30):
        self.socket_path, self.timeout = socket_path, timeout

    def _get(self, path: str) -> dict:
        c = _UnixConnection(self.socket_path, self.timeout)
        try:
            c.request("GET", path, headers={"Host": "docker"})
            r = c.getresponse()
            body = r.read(MAX_RESPONSE + 1)
            if r.status != 200 or len(body) > MAX_RESPONSE:
                raise ResolveError("manifest_unverifiable", f"API answered {r.status}")
            return json.loads(body)
        except (OSError, ValueError, http.client.HTTPException) as e:
            raise ResolveError("manifest_unverifiable", f"API unavailable: {type(e).__name__}") from None
        finally:
            c.close()

    def version(self) -> str:
        return str(self._get("/version").get("ApiVersion"))

    def inspect_reference(self, reference: str) -> str | None:
        """Image ID of a local reference (name:tag, name@digest or ID); never pulls."""
        if not reference or reference.startswith("-") or len(reference) > 512 or any(c in reference for c in "?#% \\"):
            raise ResolveError("identity_mismatch", "invalid reference")
        doc = self._get(f"/images/{urllib.parse.quote(reference, safe=':/@')}/json")
        i = doc.get("Id") if isinstance(doc, dict) else None
        return i if isinstance(i, str) and _DIGEST.match(i) else None

    def inspect(self, image_id: str, api_version: str) -> dict:
        if not _DIGEST.match(image_id):
            raise ResolveError("identity_mismatch", "an image ID is required")
        api_tuple(api_version)
        return self._get(f"/v{api_version}/images/{urllib.parse.quote(image_id, safe=':')}/json?manifests=1")


def resolver(api: EngineAPI | None = None):
    """SG5 resolver: inspect twice around the decision; any change between the reads blocks."""
    api = api or EngineAPI()

    def run(image_id: str, art: dict, layers: list[str] | None) -> dict:
        ver = api.version()
        first = api.inspect(image_id, ver)
        out = resolve(first, image_id=image_id, manifest_digest=art["manifest_digest"], config_digest=art["config_digest"],
                      platform=art["platform"], layers=layers, api_version=ver)
        second = api.inspect(image_id, ver)
        again = resolve(second, image_id=image_id, manifest_digest=art["manifest_digest"], config_digest=art["config_digest"],
                        platform=art["platform"], layers=layers, api_version=ver)
        if again != out or (first.get("RootFS"), first.get("Descriptor")) != (second.get("RootFS"), second.get("Descriptor")):
            raise ResolveError("artifact_changed_or_removed", "the daemon's view changed during the check")
        return out
    return run
