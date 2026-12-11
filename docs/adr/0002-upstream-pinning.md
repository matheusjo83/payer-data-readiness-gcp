# ADR 0002 — Upstream pinned to a released tag by commit SHA

Status: **accepted** · 2026-12-11 (Q-01)

Pin v3.10.0 `659ffa0de138ac3d9293a1387317a6646c96acaa` (`upstream.lock`). Never consume `main`,
never modify upstream, upgrade only after an impact assessment and approval. Image digests are
resolved and recorded in `upstream.lock` when images are first built (0.3-01).

The AWS implementation's baseline (v3.9.0 for its C1) is not changed from here. A future
alignment of AWS, Azure and GCP to one baseline is required before the definitive comparative
campaign (doc 02, doc 13).
