# 61. `images` check: static state for candidate Dockerfiles

Status: **implemented offline** (2026-12-21). Authorized by the owner on 2026-12-21 as a corrective PR before the R1
Dockerfile PR (#40). Policy unchanged; workflow unchanged; nothing built, scanned or run. USD 0.00.

## 1. Problem

PR #40 adds only `candidates/duckdb-d/Dockerfile`, which the trusted policy 1.3.0 authorizes by SHA-256. The `images`
check still answered `build_not_authorized`:

- the classifier marks any file named `Dockerfile` as image content (correct: it must never be hidden);
- the decision then judged only the five project Dockerfiles (`DOCKERFILES`) against build authorizations whose
  image is the Dockerfile path. Generator and HAPI are blocked by name, so that path can never pass;
- a candidate Dockerfile had no path of its own. Had it passed, the state would have been `build_authorized`, which
  makes `images.yml` build and scan the project images: a build the owner has not authorized.

Candidate images are built only by the candidate pipeline (`build_pipeline.py`, two environment approvals,
ADR 0019), never by `images.yml`.

## 2. Change (`tools/security/gate/ci_images.py`)

New state `candidate_recipe_static` (conclusion `success`). It applies to paths matching exactly
`candidates/<id>/Dockerfile` (`<id>`: lowercase letters, digits, `.`, `_`, `-`; at most 64 characters). For each:

| Requirement | Failure state |
|---|---|
| present at the merge commit as a regular blob, mode `100644` (deletion, symlink, executable refused) | `build_not_authorized` |
| policy trusted (read from the base commit; the pull request's own policy never counts) | `build_not_authorized` |
| exactly one `build_authorizations` entry whose `dockerfile_sha256` equals the blob's SHA-256 (zero or several refused) | `build_not_authorized` |
| that entry's image is `pdr-candidate/<id>:<tag>` (an authorization for another candidate or a project image refused) | `build_not_authorized` |
| SG2 with that image passes (blocking constructs, unpinned base, blocked image names, unacknowledged review findings) | `build_blocked` (or `build_not_authorized`) |

Mixed pull requests:

- with documentation or security tooling: the candidate checks, then the existing static checks (policy schema of the
  change, execution-path tripwire); any finding gives `static_evaluation_failed`;
- with any other image content (a project Dockerfile, `runtime/…`, `upstream.lock`, a Dockerfile under another name or
  depth): the candidate files are judged first (a failure is final), then the **unchanged** project-image path decides.

The state is never `build_authorized`: every build, scan and upload step of `images.yml` runs only on
`steps.gate.outputs.state == 'build_authorized'` (tested), so **no workflow change is needed**. The judge is still the
base commit's copy, so this PR's own code does not judge this PR; it judges PR #40 only after merge.

Unchanged: the classifier, the five project Dockerfiles and their path, `CONCLUSION` of every existing state, the
policy, the workflow.

## 3. Tests (`tests/test_ci_images_candidates.py`, 20)

Exact match (and `build=false` in the step output); divergent hashes (one byte, line endings); no authorization;
duplicate authorizations (same image, different images); another candidate's or a project image; authorization added by
the same pull request; base without policy (bootstrap) and invalid base policy (fail closed through `main`); SG2 block,
unacknowledged and acknowledged review finding, unpinned base, blocked image name; deletion, symlink, executable; six
look-alike paths that keep the project path; mixed with a project Dockerfile, with image content without a Dockerfile,
with a bad candidate, two candidates one unauthorized, with docs and tooling, with a static failure, with an invalid
policy change; the committed policy with the R1 Dockerfile; workflow build steps gated on `build_authorized` only;
project images unchanged. The fixture repository carries the five committed project Dockerfiles, so the project path
behaves as in this repository.

Mutations [M]: 10 mutants of the new checks (match count, SHA comparison, image binding, SG2, file mode, deletion,
trusted policy, static checks, mixed detection, path pattern); all 10 caught.

## 4. Observation (pre-existing, not changed)

The project-image path judges only the five listed Dockerfiles that exist. A Dockerfile at an unlisted path (outside
`candidates/<id>/Dockerfile`) is classified as image content but not judged by SG2 itself. It cannot reach
`build_authorized` today because the generator and HAPI images are blocked, and `images.yml` builds only the listed
images anyway. If the project images are ever all authorized, this path should refuse unlisted Dockerfiles: an owner
decision for that time.

## 5. Next

After merge (owner): validate on `main`; update PR #40 from `main` and re-run its checks; the owner merges it.
