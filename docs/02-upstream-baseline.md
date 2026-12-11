# 02. Upstream baseline

Status: **approved by the owner on 2026-12-11** (decision Q-01): v3.10.0 `659ffa0`.
`upstream.lock` records the pin. Image digests are still to be resolved (backlog 0.3-01).

## Facts [I]

| Item | Value |
|---|---|
| Repository | https://github.com/matheusjo83/payer-data-readiness (MIT) |
| Latest release | v3.10.0, "Phase 12: FHIR referential integrity", marked Latest, not draft or prerelease |
| Tag commit | `659ffa0de138ac3d9293a1387317a6646c96acaa` (annotated tag object `c1abc163`, peeling to this commit — corrected 2026-12-11, first recorded as lightweight; `main` pointed at the same commit on 2026-12-11) |
| Published | 2026-12-11T02:09:41Z |
| Previous | v3.9.0 `7920c4dc87def9495260f6d7a12c0d84548b59f4` (AWS's current pin) |

## Options

| Option | For | Against |
|---|---|---|
| **B-1: v3.10.0 `659ffa0` (approved, Q-01)** | Latest functional reference; includes the referential-integrity audit; no later migration; AWS also adopts it before C2 (D-74) | AWS C1 runs on v3.9.0, so C1-vs-C1 comparisons cross versions (documented, never mixed in one claim) |
| B-2: v3.9.0 `7920c4d` | Same pin as AWS C1 | Starts on a superseded release and needs a migration later |

## Rules

Released tags only, pinned by commit SHA and verified with `git ls-remote` and the release API;
`main` never consumed; upstream never modified; an upgrade needs an impact assessment and approval.
Image digests (HAPI, PostgreSQL, Python, Temurin, k6, Syft) are re-resolved from the registries
when images are first built (backlog 0.3-01); the AWS lock's digests are a cross-check, not a source.

## Licence and attribution

MIT, Copyright (c) 2026 Matheus Julio de Oliveira. Copies of upstream or AWS code keep the
licence notice and are listed with source path and commit in `docs/17-reuse-ledger.md`.

## Cross-cloud alignment (Q-01)

The AWS implementation runs its C1 on v3.9.0 (AWS D-74). Before the **definitive** comparative
campaign, the AWS, Azure and GCP implementations must be aligned to one baseline; that is a
decision of each repository's own workflow and is not taken here. Until then a GCP result and an
AWS result on different pins are never combined in one claim (doc 13, RG-15).
