# Signature documents of the probe base

Public documents read on 2026-12-23 at 14:11Z, byte for byte (doc 73 §3). **No image layer is here.**

- `reg/`: index, `linux/amd64` manifest, image configuration, and the signatures and attestations (provenance, image
  configuration, SBOM) of both digests, from `cgr.dev`.
- `tuf/`: the Sigstore trust metadata (all root versions, timestamp, snapshot, targets, trusted root), from
  `tuf-repo-cdn.sigstore.dev`.

`python3 tools/security/verify_image_signature.py` verifies them offline. It needs the `cryptography` package.
