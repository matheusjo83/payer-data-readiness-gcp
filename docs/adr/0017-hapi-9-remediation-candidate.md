# ADR 0017: HAPI FHIR Server: HAPI 9 line as remediation candidate

Status: **Accepted as a candidate selection only** (owner decision in the A-25 phase 1.1 brief,
2026-12-15; formalized in A-26 phase 1). It records the choice of the line to investigate. It
does **not** authorize migration, a baseline change, a rebuild, a scan, an execution or a
deployment. Source: A-25 phase 1 (doc 50, PR #19, merged as `80ab9f4`).

Numbering: first drafted as 0016 in A-26 phase 1; renumbered 0017 in A-26 phase 1.2 because 0016 is
already cited on `main` (doc 43, release plan A24A-EXT) for the preserved A-24a proposal "DuckDB extensions
packaged in the pipeline image". The decision text is unchanged.

A24A-SIGN.R stays mandatory before any real approval, and SIGN.3 before anything runs. The zero
Critical gate stays in force without exceptions.

## Context

- **Upstream v3.10.0 pins `hapiproject/hapi:v8.12.0-2`.** Its historical scan found 11 Critical. rc2 still
  has 2 Critical, in spring-webmvc 6.2.19.
- **Spring Framework 6.2 has no open-source fix [D].** So the v8 line cannot reach zero Critical.
- **The JRE (Temurin 21.0.12.1) is invisible to the scanner.** OpenJDK advisories with CVSS 9.1 apply to it
  on paper [D].
- **HAPI 9 is a breaking platform line** [D]: Spring Boot 4, Spring Framework 7, Hibernate 7, Jackson 3.

## Decision (human, 2026-12-15)

The HAPI 9 line is approved **only as a remediation candidate**, to be investigated and later validated.

- The upstream v3.10.0 baseline stays unchanged, including the original HAPI.
- This decision does not authorize migration, build, scan, execution, a baseline change or deployment.

Preferred order:
1. an official fixed and compatible release, if one exists at the time;
2. a reproducible rebuild of the official starter with minimal dependency changes (the starter at
   `f92bae72`, or the official versions available then);
3. a derived image, as fallback;
4. code changes only under a separate authorization.

Tomcat, Spring and Java versions are **not** pinned by this ADR. They are chosen in phase 2 from current
security and compatibility evidence.

## Conditions for any later use

- **Security:**
  - zero Critical and zero KEV from a scan with a DB younger than 24 h;
  - the JRE checked against the OpenJDK advisories, with evidence that the matching patches are included in
    the exact build. A newer version number is not enough;
  - the inventory gaps of doc 50 §4.3 closed or named.
- **Gate:**
  - SG0–SG5;
  - A24A-SIGN.R before any real approval;
  - SIGN.3 before anything runs.
- **Functional:**
  - the doc 50 §9 matrix with explicit criteria for versionId, history, resubmission of unchanged
    resources, idempotence, conditional updates, transaction bundles, terminology, serialization,
    references, NDJSON exports, PostgreSQL persistence, schema migration, restart, authentication and
    authorization, and the CARIN, PDex, Provider Access, P2P, CRD, DTR, PAS and SMART flows;
  - no normalization of versionId or history;
  - any relevant functional deviation goes back to the owner.
- **Observability:**
  - the OpenTelemetry agent's role (metrics, logs, traces) is established before it is removed or updated;
  - the impact on EEF and on AWS/GCP/Azure comparability is assessed;
  - updating to a fixed agent is weighed against removal;
  - experimental differences are documented.
- **Deviation:** recorded against the upstream pin, with the comparison original vs candidate side by side.

## Consequences

- The v8 line remains the reference baseline, and it stays blocked for deployment.
- Phase 2 needs its own brief: build authorization (SG1/SG2) now; execution only after SIGN.3.
- Portability: nothing cloud-specific; it applies equally to the AWS and Azure implementations.
