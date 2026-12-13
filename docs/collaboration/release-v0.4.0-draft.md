# v0.4.0 release notes (DRAFT, not published)

Draft for the owner (A-11 §12). Fields marked [P] are filled after the reconciliation, S-02 and
the ledger. Publication happens only after PR #2 is integrated by squash and the 16-point check
(`tools/release/check16.py`) passes on the final head.

---

**Offline controls, HAPI rc2 candidate and S-02 tooling.** This release makes no claim of a GCP
campaign or of functional equivalence on GCP: every row of the equivalence matrix is still
PENDING VALIDATION.

## Included

- **Credentials:**
  - token renewal with one cumulative budget (3 225 s of a 3 600 s token);
  - unknown durations are refused and overruns recorded;
  - a credential guard covering SQL normalization and encoded variants;
  - S-01 client controls;
  - the incident register (doc 31).
- **Multipart and cleanup:**
  - an explicit completion verdict: the bucket is kept unless cleanup is complete;
  - the storage cost model uses parts × size × time.
- **Equivalence and inventory:**
  - multiset comparison of datasets (semantic and binary levels);
  - Cloud SQL backup and operation inventory adapters (fail closed).
- **Campaign controls (offline):**
  - 0.4-01 controller;
  - 0.4-02 adapters;
  - 0.4-03 evidence export;
  - 0.4-04 emergency dry-run.
- **`pdr-step`:** outputs are detected by a stat snapshot, no longer by the wall clock. This
  fixes an intermittent missed output.
- **ADR 0014** accepted as direction. The shim's `s03` profile (`CloudRunBackend(verify=…)`) is
  in place; authenticated S-03 is not run.
- **HAPI derived candidate rc2** (built locally, not published):
  - changes: libbrotli KEV fixed, OpenTelemetry agent removed, Tomcat 10.1.63;
  - Critical findings: 11 → 2;
  - the local regression against the original image shows functional equivalence (doc 33 §6.5);
  - the 2 remaining Criticals are Spring MVC, with no fix released in the 6.2 line, and are
    analysed individually (doc 33 §6.4).

  **HAPI stays blocked for deployment.** No exception has been granted.
- **S-02 tooling:**
  - spike, cases, independent deadline watcher and cleanup;
  - Cloud SQL Auth Proxy pinned by SHA-256;
  - rehearsed offline against a fake gcloud (doc 33 §8.6).
- **Reconciliation recorder** (`tools/cost/reconcile.py`): an incomplete reconciliation stays
  pending, and a zero needs evidence.

## Authenticated results

- **S-02 (Cloud SQL PostgreSQL 16, logical decoding with wal2json), 2026-12-12** (doc 33 §8.7):
  operationally concluded with partial technical validation: 7 passed, 3 observed, 1 failed
  (C03), 2 not measured (C12, C13). A complementary campaign S-02B is in the backlog, not
  authorized.
  - 34.5 min from T0 to verified cleanup;
  - wal2json and upstream's CDC code work unchanged through the Auth Proxy;
  - Admin-API users carry CREATEROLE;
  - `pg_switch_wal` is unavailable;
  - the slot survives a restart and a stop/start;
  - retained WAL grows about 4 GiB/h under a stalled slot;
  - revocation time (C12) and slot drop (C13) were not measured (method fixed offline).
- **G-08 and S-01 costs:** a provisional reading found no charge; the definitive cost is pending.
- **S-02 cost:** about USD 0.04 [E]; billed amount pending.

## Known findings

- A Tomcat patch release (10.1.62) introduced a new Critical. rc2 uses 10.1.63.
- The upstream provider check cannot be re-run on the same state. Its export-restart step has a
  race that upstream documents, and it was observed on both the original and the derived image.
- Cloud SQL instance deletion takes no precondition (no etag). The residual window is bounded by
  project isolation (doc 33 §8.4).
- SD-02 (Checkov pins asteval 1.0.6) is unchanged and isolated.

## Not included

Bootstrap, real WIF, authenticated S-03, deployment of HAPI or the generator, image publication,
C1, performance campaigns.

Synthetic data only. No HIPAA/CMS/production claims.
