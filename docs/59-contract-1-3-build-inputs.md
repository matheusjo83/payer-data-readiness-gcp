# 59. Contract 1.3: build inputs, built components, supplementary advisory query

Status: **implemented offline, gate 1.9.0** (2026-12-17). Approved by the owner on 2026-12-17: contract 1.3 that
separates build inputs from final components without reducing any gate's coverage, plus a supplementary OSV
query for CRoaring with verifiable identity, demonstrated coverage and fail-closed behaviour on inconclusive
results. Not authorized: reintegrating the R1 Dockerfile, builds, changes to the active policy, candidate runs.
USD 0.00.

## 1. Why

Contract 1.2 and R0 treated every SG0 acquisition as a binary present in the image (doc 58 §6). A source-built
candidate (R1 DuckDB D; later R2 Synthea and R3 HAPI remediations) has the opposite shape: the acquisitions are
**inputs** consumed by the build, the **component** is what the build produced, and its inventory is a build
output. Under 1.2, SG4 would refuse such a record. Faking the shape (declaring source archives as image binaries)
would have weakened the binding, so the contract changed instead.

## 2. What changed

| Element | 1.2 | 1.3 |
|---|---|---|
| `artifact.inputs` | absent | `{context path: SHA-256}`: SG0-verified acquisitions that are **not** in the image |
| `artifact.built` | absent | sorted image paths of components the authorized build produced; subset of `components`; needs `artifact.build` |
| `artifact.components` | SG0 binaries | SG0 binaries **plus** built components (hashed from the image after the two-build comparison) |
| `evidence.supplementary_sha256` | absent | hashes of supplementary advisory records, bound like the scans |
| SG0 coverage (SG4) | every component has an SG0 record | every input and every **acquired** component has an SG0 record; a built component never comes from SG0 |
| SG1 subject (SG4) | inventory covers the components | unchanged rule (inventory artifacts = all components) plus the exact supplementary record hashes |
| SG3 subject (SG4) | identity, platform, layers | also: the binaries SG3 hashed equal the authorized components exactly |
| SG2 coverage (SG4) | per kind | built components need a passing SG2 record of their authorized build |
| Policy contract (SG4) | not compared | the trusted policy's `approval.contract` must equal the verifier's (`contract_not_in_policy`) |
| Contracts accepted | 1.2 | 1.3 only; 1.0–1.2 refused |

Pipeline (`build_pipeline.py`, spec `pdr.candidate-spec/1.1`; 1.0 still parsed with its old meaning):
`image_path: null` marks an input; `built` lists the produced paths; `inventory: {source: image, path}` reads the
build-produced inventory from the image archive **as data** (SG3 reader, bounded capture, never executed). The
inventory must describe every built component with the hash taken from the image (`inventory_mismatch`); an
absent built file or inventory refuses (`built_component_missing`, `inventory_missing`).

No coverage removed: every 1.2 check remains; the new ones are additions. The committed policy still names 1.2
and approvals stay disabled: under gate 1.9.0 it approves nothing until the owner's policy PR names 1.3.

## 3. Supplementary advisory query (`supplementary.py`)

For a component whose inventory entry has `cpe_status: "inferred"` (CRoaring: no NVD dictionary entry).

| Requirement | Implementation | Failure |
|---|---|---|
| Verifiable identity | the entry's `source` names `repo`, `tag`, 40-hex `commit`, the build `input` and a control; the pipeline requires that input to be an SG0-verified acquisition from `<repo>/archive/…` whose archive records exactly `commit` (pax global header, read without extraction) | `supplementary_identity_unverified` before any query |
| Demonstrated coverage | a positive control: a commit of the same repository OSV lists as affected, with the advisory IDs it must return; each run queries it first | any expected ID missing: `Inconclusive`, pipeline refuses (`supplementary_inconclusive`) |
| The query | every advisory OSV lists for `commit`, all pages (at most 10) | network error, bad answer, page limit: `Inconclusive` |
| Authorization | only if the trusted policy lists the OSV endpoint in `advisory_sources` | `supplementary_not_authorized` before any query |
| Judgement (SG1) | record bound to component, identity, control and freshness (policy DB window); Critical blocks; High needs a triage entry by advisory ID; an advisory without a severity label blocks | no or doubtful record: the component stays **partially identified**, which blocks; `relevant: false` cannot waive an inferred identity |

**CRoaring values [M], read-only lookups 2026-12-17:** tag `v5.2.3` → tag object `03ab3b9a…` → commit
`f2b1a55bcfa49ec986539b05b603e26a3adcc95c`; OSV answers 0 advisories for it. Control: commit
`95de500c8dcbf2ba01c2677fe9097ce7db2f4f70` (where OSV-2023-155 and OSV-2023-165 were introduced; OSS-Fuzz heap
overflows fixed in 2023) returns both IDs. The lock's CRoaring URL is `github.com/RoaringBitmap/CRoaring/archive/…`,
so the identity check applies. Limitation: OSV's coverage of CRoaring comes from OSS-Fuzz and repository
advisories; the control proves the source answers for this repository, not that every possible flaw is listed.

## 4. Reuse (R2 Synthea, R3 HAPI, AWS, Azure)

One implementation: `authorization.py`, `build_pipeline.py`, `sg1_inspect.py`, `sg4_approval.py`,
`supplementary.py` name no candidate (tested). A source-built candidate supplies only data: its spec (inputs with
`image_path: null`, `built`, image inventory), its inventory generator (with `source` blocks for inferred
identities), its policy entries. Java candidates (R2, R3) use the same fields; the OSV query is by Git commit, so it
is ecosystem-neutral.

## 5. R1 recipe changes (offline; Dockerfile still held out)

`gen_inventory.py`: CRoaring entry carries its `source` (values above); the artifact name becomes the module's
image path (`--image-prefix`, default `usr/local/lib/python3.12/site-packages/` [H] until the first authorized
build). `spec.draft.json`: spec 1.1 shape (24 inputs, one built module, inventory from the image); still not
loadable (not under `security/candidates/`, Dockerfile absent).

## 6. Tests

`tests/test_contract_1_3.py` (41): record fields; SG1 inferred handling; supplementary identity, control,
network, paging, freshness, findings; pipeline with an input, a built module, the image inventory and a fake OSV;
SG4 refusals (supplementary removed or replaced, policy for another contract, input without SG0 record); reuse.
Mutations of the 12 new checks were each caught. Full suite: 1406 tests OK.

## 7. Still owner-gated

Policy PR (contract 1.3, `advisory_sources`, artifact types for source archives and tools, build authorization,
grants); Dockerfile reintegration with its build authorization; environment `gcp-candidate-build`; template v2
install; anchor; V1–V3 campaign.
