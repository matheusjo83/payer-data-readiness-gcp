# 15. Risks and limitations

Status: living register, revised 2026-12-11.

Likelihood / impact: L, M, H. Labels as in document 03.

| ID | Risk or limitation | L | I | Mitigation | Retire by |
|---|---|---|---|---|---|
| RG-01 | **Confirmed (Q-03): no Google Cloud organization.** No IAM Deny, no org policies, no VPC Service Controls, no folders (doc 07 §6) | certain | M | Project isolation (P-2); custom roles; resource-level bindings; Terraform security checks; audit; residual risks listed for approval (doc 18) | accepted residual at G-08 |
| RG-02 | Labels confer no authorization [D]; ownership forgeable by label edits | H | M | Registry + state + label cross-check; campaign SAs have no access to the registry's control copy beyond their prefix | v0.4.0 tests |
| RG-03 | DuckDB cannot use GCS without an HMAC key | M | H | Spike S-01: bearer token or gcsfuse volume; HMAC **not authorized** (Q-06) | v0.3.0 / S-01 |
| RG-04 | Cloud Run in-memory filesystem: large temp files (Synthea output, DuckDB spill, validator caches) consume RAM | H | M | Size-limited in-memory volumes, spill to GCS path, larger memory profile; measured in C1 | v0.3.0 / C1 |
| RG-05 | `pg_switch_wal()`/`CHECKPOINT` not available to `cloudsqlsuperuser` | M | M | Non-superuser drill adapter (AWS logic) | C1 |
| RG-06 | `max_slot_wal_keep_size` flag availability or range [P] | L | M | Check flag list at G-04; else documented difference | G-04 |
| RG-07 | Failure checks need to stop one container of a multi-container service — not a platform operation | H | M | Adapter (process control inside the sidecar or revision swap); possibly PARTIALLY EQUIVALENT | v0.3.0 |
| RG-08 | Direct VPC egress: jobs > 1 h "might experience connection breaks" [D] | M | M | Reconnect logic; record breaks; keep steps < 1 h at 1x | C1 |
| RG-09 | Internet egress without NAT relies on Cloud Run default egress with `private-ranges-only` [H] | M | H | Verify in C1 smoke first step; NAT priced as fallback (USD 0.0014/VM-h + 0.045/GiB) | C1 |
| RG-10 | Budget alerts lag hours and do not cap [D] | H | H | TTL, cost meter, watchdog, small sizes, timeouts, max instances | v0.4.0 |
| RG-11 | Forgotten resources ≈ USD 427/month | L | H | Watchdog validated before C1; budget alerts; audit | v0.7.0 |
| RG-12 | C1 duration priors unknown; the estimate is sensitive to the window | M | M | Local timing priors (0.5-03); cost meter stop at 2.80 | v0.5.0 |
| RG-13 | tx.fhir.org and package registry are live dependencies | M | M | Record server version; validation as functional, not timed; inconclusive if unavailable | each run |
| RG-14 | k6 2.4.0 image carries a Critical zlib CVE (AWS finding [I]) | H | L | No load test in C1; re-check digests | after C1 |
| RG-15 | Cross-version comparisons with AWS (v3.9.0 vs v3.10.0) | M | M | Never mix versions in one claim | always |
| RG-16 | Knowledge transfer from AWS biases effort measures | H | M | Declared in the article; reuse ledger | always |
| RG-17 | Identifiers leaking into public evidence (project numbers, SA emails) | M | H | Sanitizer patterns + checks before publication | v0.4.0 |
| RG-18 | Results read as compliance or production claims | M | H | Explicit statements; representative ≠ certified | always |
| RG-19 | us-east1 prices and E2 prices not extracted | — | L | Extract before G-02; G-A priced before use | G-02 |
| RG-20 | GCS conditional writes are a fencing token only for GCS objects; resource APIs accept none | M | M | Lease check before each destructive call; record in-flight operations | v0.4.0 |
| RG-21 | Cloud SQL may retain backups after instance deletion [P] | M | L | Disable backups; audit lists retained backups | C1 |
| RG-22 | Free tier or credits may make billed ≠ gross | M | L | Report gross, credit-eligible, credits consumed, net, projection without credits separately; never assumed | reconciliation |
| RG-23 | Control-plane line USD 3.00 covers a limited number of months at the estimated idle rate | H | M | Q-13: create control project late, keep it only while campaigns are active | G-04 |
| RG-24 | Deploy identity can write registry and labels the watchdog reads | M | M | Hard age cap in the watchdog (doc 11 §2) | v0.2.0 tests, G-11 |
| RG-25 | Generated DB passwords are stored in Terraform state [H] | H | M | State bucket in control project, prefix-conditioned access; synthetic data; rotate per campaign (campaign databases are destroyed) | G-06 |
| RG-26 | G-A control VM needs internet egress (images, tx.fhir.org) | H | L | Q-14 exception, off by default | 0.8-03 |
| RG-27 | Offline tests (mock providers, fakes, simulated IAM) prove no GCP behaviour | certain | M | Every result labelled with its level; level-A tests at the gates | always |
| RG-28 | A lease writer can delete or overwrite the lease (GCS overwrite needs delete); a call issued between intent and deletion lands | M | M | Fail-closed acquisition from noncurrent versions, intent hand-over, reconciliation; Firestore evaluated (ADR 0013, doc 23) | G-08 |
| RG-29 | The 6 h global watchdog cap does not keep C1 within USD 5.00 when failures combine (estimate 5.44) | M | M | 5 h cap during C1 (recommended, doc 06); act-mode validation before C1 | G-11, G-13 |
| RG-30 | GCP resource delete APIs take no external fencing token; Cloud SQL, Compute, Workflows and Scheduler deletes take no precondition at all | certain | M | Intent records and reconciliation; `etag` where offered (doc 23 §4) | 0.4-02 |

## Security debt

| ID | Debt | Accepted by | Due | Plan |
|---|---|---|---|---|
| SD-01 | PyYAML (CI) and Checkov pinned by version, not by hash; transitive dependencies not reviewed (Q-18) | owner, 2026-12-11, temporary | before G-07 or any authenticated workflow, whichever first | **integrity closed in v0.3.0:** hash locks for PyYAML and Checkov with 96 transitive packages (`tools/requirements/`), `--require-hashes --no-deps`, install verified on Python 3.13 and 3.14, `pip check` clean. **Open:** pip-audit 2.10.0 reports advisories in Checkov's dependencies (SD-02); rescan before G-07 |
| SD-02 | Checkov 3.4.14 pins `asteval==1.0.6` (GHSA-9w56-46f6-3qhx; PYSEC-2026-3807 / CVE-2026-55244; fixed in 1.0.9); `ecdsa` 0.19.2 (CVE-2024-23342, timing attack on signing, no fix) and `orjson` 3.13.0 (four advisories, no fixed version) (pip-audit 2026-12-11) | owner, 2026-12-11, temporary (A-06: no forced override) | review at every Checkov release and before G-07; resolved or a demonstrated mitigation approved before any authenticated workflow | doc 25: not applicable to Checkov's asteval configuration per inspection and probe [I, L]; Checkov isolated in its own job, no token, no secrets, no network; closing condition: Checkov release allowing asteval ≥ 1.0.9 |

Not claimed by this project: HIPAA, CMS certification, production readiness, regulatory
compliance, or equivalence beyond the matrix in document 08.
