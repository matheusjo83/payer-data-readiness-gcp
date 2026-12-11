# 27. Images: vulnerability inventory, policy, CI and equivalence (A-09 §6)

Status: 2026-12-11. All of this is local and measured unless labelled otherwise. The scanner is
Grype with DB schema v6.1.10, built 2026-12-11T06:24:32Z (checksum in the inventory). The SBOMs
come from Syft. Scanner and DB versions are pinned in `tools/images/build_and_scan.py`. No image was
published; no registry was used.

## 1. Deduplicated inventory

`tools/images/inventory.py` produces `docs/evidence/v0.3.0/images/vulnerability-inventory.json`.
Each entry is one (id, package, version, type) with its images, ecosystem, location, dependency
path, fix state, fixed-in versions, KEV/EPSS flags and the triage of §2. Counts **per image are
occurrences**; the distinct totals below are not sums.

| | Critical | High |
|---|---|---|
| distinct (id, package) | 32 | 312 |
| distinct ids | 20 | 140 |
| known exploited (KEV) | CVE-2026-111497 libbrotli1 (hapi) | |

Critical occurrences per image:

| Image | Critical | Class (policy.json) |
|---|---|---|
| python-base | 0 | upstream_reference |
| fhir-python-upstream | 0 | upstream_reference |
| api | 0 | derived, runtime, deployment candidate |
| **pipeline** (runtime, after the split) | **0** (was 17) | derived, runtime, deployment candidate |
| **generator** (Synthea) | 17 | derived, data_generation, deployment candidate |
| hapi | 11 | upstream_reference, runtime, deployment candidate |
| postgres-base, legacy-db | 4 each (the same 4) | upstream_reference only (on GCP the database is Cloud SQL) |

## 2. Critical findings (A-09 §6.2–§6.4)

The full analysis per finding is in `tools/images/triage.json`: component, applicability,
mitigation, status. Analysis never hides or downgrades a finding.

### PostgreSQL (4)

- **Findings.** libxml2 CVE-2026-6653 (Debian: won't fix) and three Go standard library advisories
  in the `gosu` binary of the postgres entrypoint (fixed in newer Go).
- **Why these images are not deployed.** On GCP the legacy database is Cloud SQL, whose image is
  managed by Google. These images exist only for the local reproduction of the upstream stack.
- **No major upgrade.** A PostgreSQL 17 move would need an ADR and is not proposed.
- **If the local reference must be clean:** take a newer `postgres:16` patch digest (gosu
  rebuilt), with the upstream equivalence run repeated.

### HAPI (11)

- **libbrotli1 (KEV, EPSS 0.99998).** Fixed in Debian `1.1.0-2+deb13u1`.
- **Seven embedded Tomcat findings.** Fixed in 10.1.62.
- **OpenTelemetry Java agent.** Fixed in 2.26.1.
- **Two spring-webmvc advisories.** **No fix available**.

There is no automatic upgrade. The options are:

- (a) A newer upstream HAPI tag, if upstream adopts it.
- (b) A derived image that upgrades only libbrotli1 and the agent. Tomcat is inside the HAPI WAR,
  so the change has to come from a HAPI release.

Both need the functional regression of §5. HAPI stays **blocked** for deployment until its
Criticals are resolved. Internal ingress is a compensating control, not a fix.

### Synthea (17)

All 17 come from the Synthea v4.0.0 jar:

- commons-text 1.9 (Text4Shell class, EPSS 0.999);
- HL7 FHIR core 5.6.36 (fixes in 5.6.92 or the 6.9.x major line).

The owner's preference has been implemented. Synthea and Java left the runtime image: `pipeline`
now has 0 Criticals and no Java. They moved to a separate `generator` image, built `FROM` the
pipeline image so the Python layer is identical.

- **Synthea is still in reproduction.** `pdr-step run synthea` runs only in the generator image.
- **Each image refuses the other's steps.** `PDR_IMAGE_ROLE` makes pdr-step exit 2 on a mismatch
  (tests in `tests/test_pdr_step.py`).
- **The split does not fix the 17 findings.** It moves them out of every runtime path. The
  generator still needs isolation: no network egress, write-only output prefix, no credentials
  beyond that prefix, a run only at data generation. It stays blocked for deployment until a fixed
  Synthea release exists and passes dataset equivalence.

## 3. Policy (A-09 §6.5)

`tools/images/policy.json` holds the image classes and a `deployable` list. The list is empty:
nothing is authorized for deployment.

- **Severity.** Critical blocks.
- **Exceptions.** Each exception names one finding in one image and must carry id, image, package,
  version, scope, justification, exposure, compensating control, owner, review date, closure
  criterion and the approver. There are **no exceptions** and no generic ones.

`tools/images/gate.py` is the gate:

- **Verdicts.** Per image: `blocked`, or `pass (policy only; not a security approval)`.
- **Errors** are raised for an invalid or expired exception, and for a blocked image listed as
  deployable.
- **`--enforce`** is for the future publication gate (G-12).

Current verdicts: api and pipeline pass on policy; **generator blocked (17), hapi blocked (11)**.
The reference images are not gated, but their Criticals stay visible in the inventory.

## 4. Images CI (A-09 §6.6)

`.github/workflows/images.yml` triggers on `workflow_dispatch` and on pull requests that touch
images or their tools. It has `contents: read`, a 75-minute timeout, no GCP credentials and no
registry. Actions are pinned by SHA. Steps:

1. Clone upstream at the locked tag and verify the commit SHA.
2. Build reproducibly with pinned bases (digests), then produce SBOM, scan and provenance labels.
3. Check digest and label (`verify`), licences and the derived-vs-base package diff.
4. Compare with the committed evidence (`compare.py`: the package set per image must be equal).
5. Check exceptions and run the gate in **reference mode**, which reports and does not fail on
   Criticals in non-deployable images.
6. Upload sanitized evidence as an artifact.

The **deployment gate** is `gate.py --enforce` at publication time, which is not authorized. A
reference scan is not a deployment approval.

## 5. Equivalence per image (A-09 §6.7)

| Image | Digest | Changes vs before | Packages | Binaries/config | Functional | Data | API | Perf | Limits |
|---|---|---|---|---|---|---|---|---|---|
| pipeline | new local id (summary) | Java and Synthea removed; `PDR_IMAGE_ROLE=runtime` | 73 packages added over python-base (Java set gone) | no `java` binary (checked) | pdr-step tests 27 OK; `run synthea` refused (exit 2) | unchanged for non-Synthea steps (same Python layer) | n/a | C1 benchmark not re-run [P] | `fhir/validate.py` needs Java and is not a C1 step; it would run in the generator image |
| generator | new | pipeline + openjdk-21 + Synthea jar (checksum verified) | +119 over pipeline | Java 21.0.13 | `run synthea` rc 0 | **same records in all 24 files** (sorted SHA-256 equal; 609 078 records) | n/a | 36 s local, same order as before [M] | record **order** varies between runs of one image, so byte equality is not a valid criterion (evidence `synthea-equivalence.json`) |
| api | unchanged recipe | rebuilt | equal set | | API tests in CI | | contract unchanged | | |
| hapi, postgres-base, legacy-db, python-base, fhir-python-upstream | upstream digests (lock) | none | | | | | | | reference |

The Synthea comparison is what makes the split acceptable. Settings were unchanged across all runs
(v4.0.0, seed 42, population 500, reference date 20260928). The output contained exactly the same
records before and after the split. Two runs of the same generator image produced the same records,
but in a different order. The equivalence criterion is therefore the per-file record multiset.

## 6. Open items

- HAPI and Synthea fixes depend on upstream releases. Both stay blocked; doc 04 lists them for the
  publication gate.
- A C1 re-run with the split runtime image needs no GCP and is planned in the later-version
  offline work [P].
