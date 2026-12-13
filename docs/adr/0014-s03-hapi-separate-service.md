# ADR 0014: S-03 alternative A, HAPI FHIR as a separate Cloud Run service

Status: **accepted as architectural direction** by the owner, 2026-12-11 (A-11 §4), with the
conditions below. History: proposed 2026-12-11 (A-10 §11). **Not** proof of equivalence and
**not** an authorization to run S-03 authenticated or to create any Cloud Run service. Amends
ADR 0001 (one Cloud Run service with sidecars) for the S-03 evolution.

## Owner decision and its conditions (A-11 §4)

- Offline implementation authorized. Preserved: the 12 upstream failure checks unchanged; the
  reversible prototype `CloudRunBackend(verify=True)`; a separate test profile; a safe default
  (the default stays the current behaviour until a profile selects verification); the read-back
  of the service's effective state.
- Checks 10–12 keep their current class (**not shown on GCP**, refused with exit 2) until
  authenticated evidence exists; never promoted automatically to equivalent.
- Scale-to-zero unavailability is not a server crash; failures are classified as application,
  dependency, infrastructure or network, and the fidelity differences are recorded (doc 33 §7).
- The authenticated S-03 plan is in doc 33 §7; S-03 is not run in this stage.

## Context

Upstream's failure suite has 12 checks. Checks 10–12 ("FHIR server unreachable", "server back",
"export completes after recovery") stop the HAPI container with `docker stop` and observe the
gateway. In the one-service design (ADR 0001) HAPI is a sidecar sharing localhost with the
gateway: there is nothing to cut, so checks 10–12 are refused on GCP (exit 2), never passed
(doc 19 S-03, doc 29 §2). Two alternatives were kept by A-09: **A** separate service in every
campaign, **B** separate service only in the failure campaign.

## Decision proposed

**A.** HAPI runs as its own Cloud Run service (internal ingress, its own service identity, the
gateway calling it with an ID token) in every campaign. The shim maps upstream's `docker
stop/start <hapi>` to manual scaling 0/1 of that service (`run:<service>`, already in
`runtime/pdr_step/shim.py`). B remains the fallback.

## A versus B

| Criterion | A | B |
|---|---|---|
| Failure-test fidelity (10–12) | high for "server down": the gateway gets refused/503 from the front end; **not** a network partition (no timeout shape) [H until S-03] | same, only in the failure campaign |
| Functional equivalence to upstream | upstream compose runs HAPI as its own container: A is closer in every campaign | C1 keeps sidecars; the failure campaign differs from C1 |
| Isolation | HAPI's crash, memory and CPU separate from the gateway; separate scaling | only in that campaign |
| Security | one more service identity and an invoker binding (gateway → HAPI); internal ingress on both; no public endpoint | as A, in one campaign; two IAM models to review |
| Complexity | one topology; two services in Terraform; service-to-service auth | two topologies to build, test, document and compare |
| Costs [E] | second service's instance time plus a cold start per campaign: about +USD 0.05–0.10 per C1 (doc 29 §2); min-instances 0 between phases avoids idle time | that cost only in G-14 |
| Production-architecture impact | changes ADR 0001 (this ADR) | none on C1; a documented test-only divergence |
| Test impact | the 12 checks keep their text; 10–12 become runnable; 6–9 keep the Cloud SQL adapter; 1–5 unchanged | same checks; results of C1 and G-14 not directly comparable |
| Cloud Run compatibility | supported: internal ingress, manual scaling, ID-token auth [D]; scaling 0 → requests answered by the front end [H] | same |
| AWS/Azure comparability | close: AWS runs HAPI as its own task | partial |
| Residual risks | scale-to-0 is not a crash (no in-flight connection reset) [H]; latency between services adds to performance figures (measured, labelled); manual-scaling PATCH returns an operation and the backend does not yet wait for it (below) | a pass in G-14 could be read as valid for C1 |

## Consequences

- The 12 checks are kept as they are; none is removed; refused stays exit 2 until a run.
- Equivalence class of 10–12: **partial** at most, until an authenticated run compares outcomes;
  "integral" only if the gateway's observable behaviour matches upstream's.
- Performance results of GCP include one extra network hop gateway → HAPI; this is recorded in
  the equivalence matrix, never subtracted.

## Before approval (offline, reversible)

1. Shim Cloud Run backend: wait for the PATCH operation and read the service back
   (post-condition `manualInstanceCount`), as the Cloud SQL backend already does (A-09).
   **Prototyped** (A-10): `CloudRunBackend(verify=True)`, off by default; 2 tests in
   `tests/test_pdr_step.py`. Reverting is removing the flag.
2. Terraform: the second service behind a feature variable defaulting to the current topology, so
   the change can be reverted by a variable; checked by `check_terraform` and Checkov offline.
3. IAM model: the gateway's identity gets `run.invoker` on the HAPI service only; the IAM checker
   gains a negative test (nobody else invokes it).

## Validation (blocked: S-03 authenticated, not authorized)

Scale to 0 and back with timings; gateway behaviour while HAPI is at 0; checks 10–12 through the
unchanged upstream runner; cost measured.
