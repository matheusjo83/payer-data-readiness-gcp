# v0.4.0 release notes

Published under A-13 after the squash merge of PR #2. These notes are the release body.
Merge commit on `main`: `024d9ee` (tree identical to the approved head). Release published
2026-12-13T00:39:27Z: https://github.com/matheusjo83/payer-data-readiness-gcp/releases/tag/v0.4.0
Levels: [M] measured, [E] estimate (gross list prices), [H] hypothesis, [P] pending.

---

**v0.4.0: offline lifecycle controls, HAPI rc2 candidate, first Cloud SQL spike.** This release
makes no claim of a GCP campaign or of functional equivalence on GCP: every row of the
equivalence matrix is still PENDING VALIDATION. Synthetic data only; no HIPAA/CMS/production
claims.

## 1. Implemented offline (tested locally and in CI, not run on GCP)

- **Credentials:**
  - token renewal with one cumulative budget (3 225 s of a 3 600 s token); unknown durations are
    refused and overruns recorded;
  - a credential guard (SQL normalization, encoded variants);
  - S-01 client controls;
  - the incident register (doc 31).
- **Multipart cleanup** with an explicit completion verdict; storage cost modelled as
  parts × size × time.
- **Multiset dataset equivalence**, at the semantic and binary levels.
- **Campaign lifecycle:**
  - 0.4-01 controller;
  - 0.4-02 inventory adapters, including Cloud SQL backups and operations (fail closed);
  - 0.4-03 evidence export;
  - 0.4-04 emergency dry-run.
- **`pdr-step`:** outputs are detected by a stat snapshot instead of the wall clock. This fixed
  an intermittent missed output.
- **ADR 0014** accepted as direction: the shim's `s03` profile (`CloudRunBackend(verify=…)`).
- **HAPI derived candidate rc2**, built locally and not published:
  - libbrotli KEV fixed, OpenTelemetry agent removed, Tomcat 10.1.63;
  - Critical findings 11 → 2.
- **S-02 tooling:**
  - spike, cases, independent deadline watcher, cleanup;
  - the budget comes before the instance (fail closed);
  - rehearsed against a fake gcloud.
- **Reconciliation recorder.** A provisional or incomplete reading stays pending; a zero needs
  evidence.
- **Release check.** `tools/release/check16.py`, which reads the rulesets for `main` protection.

## 2. Validated in authenticated experiments

**S-02** (2026-12-12, Cloud SQL for PostgreSQL 16.16, us-central1-f, temporary project, deleted):

- **Run.** 34.5 min from the watcher's start to verified cleanup, against a 2 h window. The
  watcher never had to act.
- **Passed [M]:**
  - C01: logical-replication settings;
  - C02: REPLICATION role and upstream schema;
  - C04: wal2json format-version 2 with upstream's options;
  - C07: consumer restart without loss or duplicate;
  - C08: upstream's CDC code unchanged through the Cloud SQL Auth Proxy;
  - C09: the slot and `confirmed_flush_lsn` survive a restart;
  - C11: stop/start adapter with post-condition.
- **Cleanup verified [M]:**
  - project DELETE_REQUESTED, billing off;
  - no instance; service accounts deleted;
  - budget deleted (cleanup rc 0; absence confirmed manually by the owner in the console);
  - no local residue.

Earlier spikes (v0.3.0): G-08 lease spike, S-01 DuckDB/DuckLake on Cloud Storage.

## 3. Partial validations

- **S-02 is operationally concluded, with partial technical validation:** 7 passed, 3 observed,
  1 failed, 2 not measured. Not reclassified.
  - **C03 failed.** Users created through the Cloud SQL Admin API are members of
    `cloudsqlsuperuser` and can `CREATE ROLE`.
  - **C12 partly measured.** NOREPLICATION took effect; the revocation time was **not measured**
    (method artifact, fixed offline).
  - **C13 not verified.** The real error was masked; method fixed offline. The slots ended with
    the instance.
  - **Observed:**
    - C05: `pg_switch_wal` is unavailable even to `postgres`;
    - C06: settable flags; the minimum `max_slot_wal_keep_size` is 100 GiB;
    - C10: retained WAL under a stalled slot, about 4.05 GiB/h for the case's write loop [M].
- **HAPI rc2 regression against the original image (local):**
  - run 1: 560/560 vs 559/560;
  - 28 fresh preparations: all 175/175;
  - export-restart check: original 16/16, rc2 15/16. The race is upstream-documented and seen on
    both images.

  Functional equivalence within this evidence; **not** a security approval.

## 4. Hypotheses not verified

- WAL extrapolation [H]: at 4.05 GiB/h, a 10 GiB disk would fill in about 2–2.5 h. The rate
  depends on the write workload; upstream's own rate was not measured.
- Revocation propagation time on Cloud SQL (C12) [P].
- Least-privilege user creation by SQL avoiding `cloudsqlsuperuser` membership [H] (S-02B).
- Runtime reachability of the two Spring MVC findings in HAPI. Static and negative probes found
  none; that does not prove the code is unreachable.

## 5. Blocked

- **HAPI deployment.** 2 Spring MVC Criticals with no 6.2 OSS fix. No exception has been granted;
  each needs an individual decision.
- Generator image deployment and image publication.
- Not authorized: S-02B, S-03 authenticated, bootstrap, real WIF, C1, performance and scalability
  campaigns, any spend outside approved envelopes.
- SD-02 (Checkov pins asteval 1.0.6): isolated, unchanged.

## 6. Costs (USD unless noted)

| Experiment | Estimated [E] | Observed | Definitive |
|---|---|---|---|
| G-08 (A-08) | 0.65 nominal | provisional owner reading 2026-12-12: no charge identified (BRL 0.00) | **pending** |
| S-01 (A-09) | 0.05 nominal | provisional owner reading 2026-12-12: no charge identified (BRL 0.00) | **pending** |
| S-02 (A-11) | ≈ 0.04 for the run (0.15 planned) | not yet read | **pending** |

- No estimate or provisional reading is recorded as a definitive cost; nothing is recorded as
  zero.
- Next reading: not before 2026-12-15T23:13Z and after the December 2026 billing period closes.
- Authorized exposure on the spikes line: 2.67 of 7.00. Total budget 50.00; the 10.00 reserve is
  not authorized.

## Next

The Experimental Evidence Framework (offline) is the next priority, under its own brief.
Backlog: S-02B, PG-WAL-01, S-03, bootstrap, C1, none authorized (docs/04-release-plan.md).
