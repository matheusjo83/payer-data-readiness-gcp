# 33. A-11 reviews and plans

Status: 2026-12-11/12. Offline except where a section says otherwise. Labels: [M] measured,
[L] local test, [S] simulation or mock, [D] documentation, [E] estimate at gross list prices,
[H] hypothesis, [P] pending.

## 1. Token renewal review (A-11 §6; `runtime/pdr_step/credentials.py`)

**Finding fixed.** Clock skew was counted twice: once in the required life and once on the
token's side. A fresh 3 600 s token therefore covered only 3 165 s, while the "too long" refusal
started at 3 225 s. Statements between those two values failed as "renewal failed" instead of
"split the statement".

**Margins are cumulative.** Margin 300 s, skew 60 s and latency 15 s are added. The skew is
applied once, to the token side (`exp − skew − now`). A freshly issued token therefore covers
**3 225 s** (`Policy.max_statement_s`). The nominal 3 600 s is never the limit.

| Rule | Test |
|---|---|
| Estimate × attempts ≤ 3 225 s, otherwise refused before any renewal | 3 224 and 3 225 s accepted; 3 226 refused; 1 700 s × 2 attempts refused |
| Duration unknown (`None`): refused; split into bounded, idempotent parts | `test_unpredictable_duration_is_refused` |
| A token issued earlier is renewed when its remaining life is short | `test_token_issued_earlier_is_renewed` |
| A source returning a shorter life than expected (1 800 s) limits the statement to 1 425 s | `test_token_with_shorter_life_than_expected` |
| Slow renewal is judged on the token's life **after** it returns | `test_slow_renewal_is_judged_after_it_returns` |
| Clock difference within the skew bound: renewal at the exact boundary | `test_divergent_clock_inside_the_skew_bound` |
| A statement longer than its estimate: the overrun is recorded | `test_overrun_is_recorded_not_hidden` |
| Overrun into expiry: 401; a non-idempotent statement is not retried | `test_overrun_into_expiry_...` |
| Commit failure, ambiguous outcome, renewal after a 401, second 401, 403 | the A-10 tests, kept |

An estimate is a bound the caller commits to; it does **not** guarantee completion before expiry.
A statement that runs past it meets an expired token and is handled as a 401. Tests: 23 [S].

## 2. Credential guard review (A-11 §7)

| Bypass attempted | Result now |
|---|---|
| Case variants (`CaLl EnAbLe_LoGgInG('http')`) | refused (SQL normalized) |
| SQL comments inside the name or between tokens | refused (comments removed before matching) |
| Quoted identifiers, several statements | refused |
| Alternative settings (`enable_logging()` without arguments, `logging_level`, `enabled_log_types`, `logging_storage`, `PRAGMA enable_logging`) | refused (fail closed: a literal naming them is refused too) |
| Token in upper case, percent-encoded, base64 (standard and URL-safe, at the three byte alignments) | found and redacted |
| Failure before the guard exists (malformed program on stdin) | only the exception class is printed (`_entry`), exit 4 |
| Pieces shorter than 12 characters | **not** recognised: documented limit (`test_known_limit_short_pieces_are_not_recognised`) |
| Encodings other than the above (hex, compression, encryption) | not recognised [limit] |
| Library messages | every step error goes through `redact` before it leaves the process |

What is kept: HTTP logging off by default; redaction and re-verification before persistence
(mode 600); stdout, stderr, exceptions; temporary files, dumps, `.gz`; argv and environment via
`/proc`; tokens on stdin. Fragment detection lowers the risk; it is not a guarantee of
non-exposure. Detailed HTTP logging stays off in authenticated environments unless specifically
authorized after a demonstration. 17 guard tests [S], 3 client tests with a local HTTP server [L].

## 3. Multipart cleanup review (A-11 §9)

- **Completion verdict.** `Report.complete` is true only when no upload is active, failed or
  deferred **and** the re-listing is empty. Reaching the 500-abort limit is never complete.
  Cleanup keeps the bucket unless the report says `complete: True`; an error or a missing
  verdict also keeps it.
- **Larger volumes.** Each run aborts up to 500 and re-lists; cleanup runs again until a run is
  complete. A test drains 10 uploads with a limit of 4 in 3 runs.
- **Kept as reviewed:** prefix scope, protected prefixes, liveness age (runtime + 120 s), intent
  before each abort, pagination, 404 as done, 429/5xx retries, 403 recorded, final re-listing,
  watchdog report-only.
- **H1 stays a hypothesis.** The `ducklake_delete_orphaned_files` 400 may be due to a missing
  `Content-MD5` header. No spike will confirm it in this stage.

**Storage-cost estimate.** Inputs:

- Price: Cloud Storage Standard, us-central1, USD 0.020/GiB-month (`gcs_standard_gib_hour`
  2.7397e-5, price list read 2026-12-11) [E].
- Parts of an incomplete multipart upload are billed as stored data until aborted [D].
- Requests: listing is one request per 1 000 uploads; each abort is one request, priced
  conservatively as class A (USD 0.005/1 000) [E/P].

The count of uploads alone does not determine storage cost: what is stored is parts × part size.

| Uploads | Parts/upload | MiB/part | Stored GiB | 24 h USD | 30 days USD | Requests USD |
|---|---|---|---|---|---|---|
| 48 | 0 | — | 0 | 0 | 0 | 0.0002 |
| 48 | 1 | 5 | 0.23 | 0.0002 | 0.0046 | 0.0002 |
| 1 000 | 1 | 5 | 4.9 | 0.0032 | 0.096 | 0.005 |
| 1 000 | 1 | 32 | 31 | 0.021 | 0.62 | 0.005 |
| 10 000 | 1 | 32 | 313 | 0.21 | 6.16 | 0.05 |
| 10 000 | 10 | 10 | 977 | 0.64 | 19.26 | 0.05 |
| 100 000 | 1 | 5 | 488 | 0.32 | 9.63 | 0.50 |
| 100 000 | 10 | 10 | 9 766 | 6.42 | **192.64** | 0.50 |

**On the USD 192.** It is the extreme row: 100 000 uploads, 10 parts each of 10 MiB, left for
30 days. It is arithmetic, not a forecast.

- S-01's 48 uploads came from small files. Their part count was not measured [P]; DuckDB starts
  the upload before it knows the size [M].
- Sensitivity: cost is linear in parts × size × time.
- Request cost does not depend on part size.

## 4. Multiset equivalence (A-11 §10; `tools/images/dataset_equivalence.py`)

The comparison uses Counter subtraction, so multiplicity is kept; it is never a set or DISTINCT.
Two levels are kept apart:

- **binary:** raw lines;
- **semantic:** canonical JSON. Key order is ignored; types count; null ≠ absent; array order counts.

10 tests [S]:

- the mandatory case: `[X, X, Y]` vs `[X, Y, Y]` is **not** equivalent, with the same size and
  the same distinct set;
- duplicates in another order are equivalent;
- missing and additional records;
- value, type, null and array-order differences;
- semantic vs binary;
- unparseable lines fail.

The 609 078-record evidence (24 files, 3 runs, 0 duplicates) is unchanged.

## 5. Inventory coverage matrix (A-11 §11)

The fail-closed rule is kept: a service not listed is a gap, and an inventory with a gap is
never complete. Cleanup and audit never treat a gap as "nothing there".

| Service (doc 10 §4) | In the architecture for | Coverage | Permission (list) | Pagination | Async delete | Limitation |
|---|---|---|---|---|---|---|
| sql.instances | C1, **S-02** | covered | `cloudsql.instances.list` | `pageToken` | operation (no precondition) | delete has no etag: residual race window (§8.4) |
| sql.backups | C1, **S-02** | covered (per instance) | `cloudsql.backupRuns.list` | `pageToken` | — | owned through the instance only |
| sql.operations | C1, **S-02** | covered (per instance, not DONE kept) | `cloudsql.instances.get` | `pageToken` | — | — |
| run.services | C1, S-03 | covered | `run.services.list` | `pageToken` | LRO; `etag` precondition | — |
| run.jobs | C1 | covered | `run.jobs.list` | `pageToken` | LRO; `etag` | — |
| storage.buckets | all | covered | `storage.buckets.list` | `pageToken` | `ifMetagenerationMatch` | multipart uploads listed separately (`multipart.py`) |
| secretmanager.secrets | C1 | covered | `secretmanager.secrets.list` | `pageToken` | `etag` | — |
| compute.instances | (none planned) | **partial** (zone `-a` only) | `compute.instances.list` | `pageToken` | operation, no precondition | other zones not listed: gap unless aggregated list is added |
| run.executions, workflows.*, scheduler.jobs, storage.softDeletedObjects, compute.networks/subnetworks/addresses/firewalls/disks, servicenetworking.connections, logging.sinks, monitoring.alertPolicies | C1 | **not covered** | — | — | — | recorded as `failed: no adapter` → inventory incomplete |
| S-02 extras: project IAM, service accounts, budget, billing state | S-02 | covered by `tools/s02/spike.py inventory` (gcloud, read-only) | resourcemanager, iam, billing viewer | — | — | spike-only tool |

**Completeness criterion.** Every audited service is listed with no error and no page limit
reached. For S-02, the spike inventory covers project, instances, operations, backups, service
accounts, user-managed keys and billing.

## 6. HAPI security work (A-11 §5)

### 6.1 Candidate rc2 (`runtime/images/hapi-derived/Dockerfile.rc2`)

The candidate starts from the pinned upstream image (`hapiproject/hapi:v8.12.0-2@sha256:0ff86aac…`)
and changes exactly three things:

- libbrotli1 → 1.1.0-2+deb13u1;
- `/app/opentelemetry-javaagent.jar` removed;
- `tomcat-embed-{core,el,websocket}` 10.1.59 → 10.1.63 inside `main.war`. Same 10.1 line; jars
  pinned by SHA-256 and verified against Maven Central SHA-512 and the Apache PGP signature
  (key 3262A061…A53CA458).

The final stage is `FROM scratch` with the edited root filesystem, so the removed jar is absent,
not hidden under an upper layer.

Checks [M]:

- **Filesystem diff against upstream:** only those files differ; owners and modes are equal.
- **WAR diff:** only the three jars and `WEB-INF/classpath.idx`; entry order unchanged.

| Image | Critical | High | Medium | Low | New findings vs upstream |
|---|---|---|---|---|---|
| upstream v8.12.0-2 | 11 | 68 | 55 | 18 | — |
| rc1 (Tomcat 10.1.62) | 3 | 53 | 50 | 17 | **CVE-2026-133325** (Tomcat 10.1.62 only) |
| **rc2** (Tomcat 10.1.63) | **2** | 53 | 50 | 17 | **none** at any severity |

Grype 0.122.1, DB built 2026-12-11T06:24Z; Syft 1.57.2 SBOMs. rc2 removes 9 Criticals and 15
Highs. rc1 is kept as a finding: a patch release can add a vulnerability, and every candidate is
re-scanned.

### 6.2 OpenTelemetry agent (removed physically)

| Topic | Finding |
|---|---|
| Dependencies | none: the agent is a standalone jar in `/app`; the WAR carries its own `opentelemetry-api`/`context`/`common` libraries (not flagged), untouched |
| Start scripts, config | distroless image, no scripts; entrypoint has no `-javaagent`; image sets no `JAVA_TOOL_OPTIONS` [M: config inspection] |
| Observability | none lost now; tracing later would use a separately pinned agent ≥ 2.26.1 or Spring/Micrometer, under review |
| Licence | Apache-2.0; removing a file needs no notice change |
| Functional impact | none expected (never loaded); regression below |
| Classification | the finding is **removed** from rc2 (component absent), not "fixed" in upstream; upstream still ships 2.24.0 |

### 6.3 Tomcat (7 Criticals in 10.1.59, plus the one found in 10.1.62)

| CVE | Component | CVSS | Fixed in (10.1 line) |
|---|---|---|---|
| CVE-2026-86248 | tomcat-embed-core | 9.8 | 10.1.60 |
| CVE-2026-86350 | tomcat-embed-core | 9.1 | 10.1.60 |
| CVE-2026-76183 | tomcat-embed-websocket | 9.8 | 10.1.60 |
| CVE-2026-101296 | tomcat-embed-core | 9.1 | 10.1.61 |
| CVE-2026-101356 | tomcat-embed-core | 9.1 | 10.1.61 |
| CVE-2026-116561 | tomcat-embed-core | 9.1 | 10.1.62 |
| CVE-2026-118028 | tomcat-embed-core | 9.1 | 10.1.62 |
| CVE-2026-133325 | tomcat-embed-core (10.1.62 only; clustering with TLS 1.3 + TLS-PSK) | 9.8 | 10.1.63 |

- **Origin.** All come from Spring Boot 3.5.14's managed Tomcat, packed inside HAPI's WAR.
- **Runtime exposure.** Tomcat is the HTTP server of every request. Severity was not discounted
  for that reason.
- **Fix.** A patch-level update within 10.1 (no API change by Tomcat's versioning policy [D]).
  HAPI is not upgraded, so no ADR is needed. The upstream fix would be a newer HAPI build; v9 was
  rejected in A-10.
- **What it is not.** This is not an indiscriminate replacement: exactly three jars of one
  component, one line, with an exact refusal in `patch_war.py`.
- **Compatibility.** Judged by the regression in §6.5.

### 6.4 Spring MVC 6.2.19 (2 Criticals in the scan; individual analysis, A-11 complement §2)

Sources:

- Grype/GHSA record in `docs/evidence/v0.4.0/hapi/rc2.grype.json.gz` [M];
- the Spring advisories at spring.io/security/cve-2026-47884 and cve-2026-47890, read 2026-12-12 [D];
- Maven Central metadata, read 2026-12-12 [D].

The scanner classification is kept as **Critical**. The vendor's lower rating is recorded next to
it; it is not used to downgrade the finding.

| | CVE-2026-47884 (GHSA-pc63-qcmh-9cmg) | CVE-2026-47890 (GHSA-j9f9-w8pj-32f8) |
|---|---|---|
| Flaw | XsltView path limitation: SSRF and RCE | SSE stream corruption while rendering view fragments |
| Affected | 6.2.0–6.2.19 (also 7.0.0–7.0.8, 6.1, 6.0, 5.3, ≤ 5.2.25) | 6.2.0–6.2.19, 7.0.0–7.0.8 |
| In rc2 | spring-webmvc 6.2.19 inside `main.war` | same |
| CVSS (GHSA/NVD, used by Grype) | 9.8, `AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H` | 9.8, same vector |
| CVSS (vendor) | MEDIUM, `AV:N/AC:L/PR:N/UI:N/S:C/C:L/I:N/A:N` | LOW, `AV:N/AC:H/PR:L/UI:R/S:U/C:N/I:L/A:N` |
| Conditions for exploitation (vendor) | the application uses `XsltView` **and** has a `"/**"` mapping that renders a view **and** the view name is not explicitly specified | the application streams view fragments over SSE **and** the attacker controls data streamed to other users |
| Known exploitation | none mentioned by the vendor; not in CISA KEV (Grype flag); EPSS 0.0055 (47th percentile, 2026-12-10) | none mentioned; not in KEV; EPSS 0.0048 (43rd percentile) |
| Applicability to HAPI's effective configuration | **not met** by static inspection: no class in `main.war` or its jars (except spring-webmvc itself) references `XsltView`, `AbstractXsltView`, `XsltViewResolver` or the `servlet/view/xslt` package [M]. HAPI serves FHIR through its own `RestfulServer` servlet, not Spring MVC view resolution [I] | **not met** by static inspection: no reference to `SseEmitter`, `ResponseBodyEmitter` or `FragmentsRendering` [M]. HAPI does not stream view fragments [I] |
| Features affected | Spring MVC XSLT views: unused | Spring MVC SSE fragment rendering: unused |
| Network exposure (planned) | internal Cloud Run ingress, reached only through the SMART gateway; no public endpoint | same |
| Authentication | requests reach HAPI only through the gateway (SMART token checked) | same; also needs an attacker who can feed streamed data |
| Can the feature be disabled | not configured, so there is nothing to switch off. Removing `spring-webmvc` would break Spring Boot's dispatcher (used by HAPI's starter) [H]; not attempted | same |
| Compensating controls | internal ingress; gateway authentication; synthetic data; temporary project; image pinned by digest; no custom Spring controllers added | same |
| Negative tests | static: bytecode search [M]. Runtime probes against rc2: see §6.5.1 | same |
| Residual risk | low: static inspection does not exclude reflective use, and a future HAPI configuration could add XSLT views | low (vendor LOW; preconditions absent) |
| Fix | 6.2.20 is **Enterprise Support only**; open-source fix only in **7.0.9** (Spring Framework 7 / Boot 4: major upgrade, ADR required, not a patch-level swap) | same |
| Proposed review date | 2026-12-31, and at every HAPI or Spring release, and before any deployment decision | same |
| Closure | HAPI build on Spring ≥ 7.0.9 (or an OSS 6.2.x fix), re-scanned with no Critical; or removal of the component | same |
| Recommendation | **keep blocked** for any non-experimental use. A **temporary exception** is justifiable for one experimental S-03 campaign under the limits in §6.4.1, if the owner grants it | same |

#### 6.4.1 Scope of a possible limited exception (proposal only; not approved)

| Limit | Value |
|---|---|
| Image | rc2 by its registry digest once pushed under G-12 (the local id is not a digest) |
| Environment | one temporary S-03 project, us-central1, deleted at the end |
| Data | synthetic only |
| Duration | one campaign, ≤ 2 h including cleanup; exception expires at the campaign's end or 2026-12-31, whichever comes first |
| Exposure | HAPI internal ingress only; gateway the sole entry; no public endpoint, no unauthenticated route |
| Identities | HAPI runtime identity with Cloud SQL client only; gateway with invoker on HAPI only; no keys |
| Cleanup | mandatory, verified inventory (doc 33 §7) |
| Validity | void if a new Critical appears in a re-scan, if the digest changes, or if any condition above is not met |

The policy for Critical findings is not relaxed globally. No exception is recorded in
`tools/images/policy.json`. HAPI rc2 stays blocked until the owner decides on each CVE.

### 6.5 Regression (local, upstream checks unchanged; A-11 complement §1)

**Method.**

- Harness: `tools/bench/hapi_regression.py`.
- Upstream: v3.10.0 at the pinned SHA, Makefile targets unchanged, same seeds and generator
  defaults.
- Stack: compose project `pdrbench`. `fhir-server` and `fhir-server-provider` use the image under
  test, and nothing else changes.
- Upstream's own `docker` calls go through `regression-bin/docker`. It maps `payer-` names to
  `pdrbench-` names and allows only stop, start, restart, kill, inspect, logs, exec, ps and
  network connect/disconnect on `pdrbench` objects.
- Each image runs on a fresh stack (`down -v` after each run). No pdrbench residue was left, and
  third-party containers were unchanged [M].
- Comparison: per check (`report|group|check`). Payer-to-payer match-group ids are random per run
  and are normalized in the key; the check itself is not changed. Report content is compared after
  removing timestamps, run ids and UUIDs.

**Run 1 (2026-12-11T23:40Z – 2026-12-12T00:40Z), full battery, original vs rc2 [M]:**

| Area | Original v8.12.0-2 | rc2 | Note |
|---|---|---|---|
| HAPI reported version | 8.12.0 | 8.12.0 | |
| Patient access API (`fhir-api-check`) | 143/143 | 143/143 | report identical |
| Provider access, payer-to-payer, consent, export (`fhir-provider-api-check`) | 175/175 | **174/175** | one check failed, see below |
| Security (`fhir-security-check`) | 112/112 | 112/112 | report identical |
| Prior authorization: CRD, DTR, PAS (`fhir-prior-auth-check`) | 107/107 | 107/107 | differences are dates only: rc2 ran after 00:00Z, so "service date + 90 d" moved by a day; retry gaps ±1 s |
| Failures (`fhir-failure-check`) | 12/12 | 12/12 | report identical |
| FHIR validation, IG profiles (`fhir-validate-all fhir-reference-profiles`) | 0 errors | 0 errors | 34 summary lines identical (CARIN/US Core, PDex/ATR, HRex, CRD/DTR/PAS, 21 profile snapshots) |
| Incremental dbt + republication + restart persistence (`fhir-publish-check`) | passed | passed | report identical |
| Reference audit, initial and incremental (patient-access and provider-access) | passed | passed | reports identical |
| Total checks | 560/560 | 559/560 | |

**The one failure.**

- Check: `export jobs: restart` → "no copy left on the FHIR server, the interrupted run's
  included (Binary count)". Expected `[200, 0]`; rc2 gave `[200, 2]` after the check's 60 s wait.
- What the check does: the gateway is killed while an export runs. On restart, the gateway
  discards the interrupted HAPI job in the background.
- Upstream's own comment on that discard says a HAPI job cancelled while still running leaves the
  files it already wrote: a known race.
- The gateway log had no "Could not discard" message.

**Repetition, same preparation (3 provider checks per image) [M].**

- 1st iteration: 175/175 on **both** images, including the restart check on rc2.
- 2nd and 3rd iterations: the **same 11 checks** fail on both images (consent and payer-to-payer).
  The upstream check is not re-runnable on the same state, because revocations and match groups
  persist. Only the first iteration of a preparation is comparable; this is a method finding, not
  an image difference.
- A read-only sampler (provider HAPI `Binary` count every 3 s) shows the count back at 0 at the
  end of every iteration on both images (maximum 5).

**Fresh-preparation samples (4 per image, alternating, `--fresh-samples 4`) [M].**

- Each sample: a fresh stack (`down -v`), the same preparation (start, data, wait,
  fhir-publish), then one provider check. Order: original-0, rc2-0, original-1, rc2-1, ...
- Result: **175/175 in all 8 samples**, on both images, including the restart check.
- Sampler (provider HAPI `Binary` count every 3 s):

| Sample | Original: max Binary (when) | rc2: max Binary (when) |
|---|---|---|
| 0 | 0 | 0 |
| 1 | 5 (from ~63 s) | 0 |
| 2 | 2 (from ~266 s) | 5 (from ~63 s) |
| 3 | 0 | 5 (from ~63 s) |

  The count was back to 0 at the end of every sample on both images.
- Second batch (`fresh2`, 10 per image, alternating, 2026-12-12): **175/175 in all 20 samples**.
  Transient Binary copies (maximum 5, first seen at about 60–64 s, back to 0 at the end) appeared
  in 7 of 10 original samples and 9 of 10 rc2 samples.
- Tally for the restart check on first-iteration runs (run 1, repetition iteration 0, both fresh
  batches): **original 16/16, rc2 15/16**.

**Conclusion [M].**

- Transient export copies on the provider HAPI occur on **both** images, so the run-1 failure is
  consistent with the race upstream documents (the background discard against a check with a
  fixed 60 s wait). It is not a consistent rc2-only regression.
- With 16 samples per image, a low-rate difference cannot be excluded. rc2's 1 failure in 16
  is recorded as an observed difference, not dismissed. The exposure that causes it (transient
  copies at the 60 s check) was seen on both images, 9 of 14 original vs 11 of 14 rc2 fresh
  samples; this does not establish a difference [M].
- All other areas were identical. rc2 is functionally equivalent to the original within this
  evidence; this is not security approval (§6.6).
- Method finding: the upstream provider check is not re-runnable on the same state.

**Timings (run 1, seconds; one sample each, comparable only as an indication) [M]:**

| Step | Original | rc2 |
|---|---|---|
| start | 17.0 | 17.3 |
| data | 114.2 | 95.4 |
| fhir-publish | 118.8 | 116.7 |
| reference-audit-initial | 85.1 | 78.6 |
| fhir-api-check | 47.4 | 43.3 |
| fhir-provider-api-check | 359.8 | 422.5 (includes the 60 s wait that ran out) |
| fhir-security-check | 44.9 | 50.6 |
| fhir-prior-auth-check | 135.0 | 136.0 |
| fhir-failure-check | 116.2 | 114.1 |
| fhir-validate | 496.8 | 475.2 |
| incremental-publish-restart | 94.3 | 113.4 |
| reference-audit-incremental | 82.8 | 100.8 |

**Not changed to make the candidate pass:** acceptance criteria, check timeouts, datasets, seeds
and configuration. Evidence: `docs/evidence/v0.4.0/hapi/regression/`.

#### 6.5.1 Spring negative probes

`tools/images/spring_probe.py` against a temporary `pdrbench-hapi-probe` container (rc2, empty
database, 127.0.0.1 only; removed after the run) [M]:

- 12 requests: `Accept: text/event-stream` on metadata, search, root and an unmapped path;
  `.xsl`/`.xslt` view names; `_format=xsl` and `application/xslt+xml`; a `..;` traversal to a
  view; a view URL parameter; actuator mappings and beans.
- No response was an SSE stream or XSLT-rendered. FHIR endpoints answered `application/fhir+json`;
  unknown paths and actuator answered 404.
- Limit: negative probes show the preconditions are absent for the requests tried, not that the
  code is unreachable. Together with §6.4 (no references in bytecode) this supports the
  applicability analysis; it does not close the findings.

Evidence: `docs/evidence/v0.4.0/hapi/regression/probe/spring-probe-rc2.json`.

### 6.6 Deployment policy proposal

| Item | Proposal |
|---|---|
| Candidate | `pdrgcp/hapi-derived:rc2`, built from `Dockerfile.rc2`; image id recorded in the evidence; to be pushed only under G-12 |
| Changes | §6.1 (3 changes) |
| SBOM, scan | `docs/evidence/v0.4.0/hapi/` (summary); rc2: 2 Critical, both Spring MVC, no fix released |
| Fixed | libbrotli1 KEV; 7 Tomcat; OTel agent removed (+15 Highs) |
| Remaining | the 2 Spring MVC Criticals (§6.4), Highs listed in the scan |
| Applicability | §6.4: features not referenced (static) |
| Regression | §6.5: 559/560 in run 1 (restart race, seen on both images); 28/28 fresh samples 175/175; restart check original 16/16, rc2 15/16 |
| Runtime probes | §6.5.1: no SSE or XSLT response in 12 probes |
| Compensating controls | internal ingress, SMART gateway, no public endpoint, synthetic data |
| Exceptions needed | **two individual Critical exceptions** (the Spring MVC pair), for the owner to grant or refuse; none is assumed |
| Status | HAPI stays **blocked** for authenticated deployment; functional regression is not security approval |

The generator image stays blocked.

## 7. ADR 0014: status and the authenticated S-03 plan (A-11 §4)

The ADR is accepted as direction. Offline work done:

- `CloudRunBackend(verify=True)`: waits for the operation and reads back `manualInstanceCount`;
- profile `PDR_SHIM_PROFILE=s03`; the default is unchanged and an unknown profile is refused.

**Failure classes for checks 10–12** (recorded separately; never merged):

- **Application:** HAPI returns errors.
- **Dependency:** HAPI is unreachable to the gateway. Scale-to-0 produces this class: the front
  end answers with refusal or 503.
- **Infrastructure:** instance crash or restart.
- **Network:** partition or timeout. **Not** reproduced by scale-to-0.

**S-03 authenticated plan (not authorized; not run).**

| Item | Plan |
|---|---|
| Resources | one temporary project; Artifact Registry repository with the gateway image and an approved HAPI image (blocked today: §6.6); Cloud Run services `pdr-s03-gw` and `pdr-s03-hapi` (internal ingress, min 0, max 1); Cloud SQL `db-f1-micro`-class for HAPI's database or HAPI on H2 (to decide; H2 loses data across scale-to-0, which the upstream check already accounts for); service identities: gateway (invoker on HAPI only), HAPI (Cloud SQL client) |
| Cases | the 12 upstream failure checks unchanged through the shim (`run:`/`sql:`, profile s03); timings of scale 0→1; gateway answers while HAPI is at 0; checks 10–12 classified per the classes above |
| Cost [E] | 2 services × ~1 h active (1 vCPU, 2 GiB) ≈ USD 0.15; Cloud SQL micro 2 h ≈ 0.03; Artifact Registry 2 GiB × 2 h ≈ 0.001; contingency 30 % → **≈ 0.25**; envelope proposal USD 0.50 on the spikes line |
| Duration | 2 h window including cleanup (same deadline model as S-02) |
| Security | internal ingress; no public endpoint; ID-token service-to-service auth; no keys; images by digest; HAPI image only after the §6.6 decision |
| Cleanup | services → repository → SQL → identities → project; verified inventory; DELETE_REQUESTED recorded |
| Acceptance | 12 checks run with outcomes recorded per class; no check promoted to "equivalent" without matching upstream's observable behaviour; inventory empty after cleanup |
| Blocked by | the HAPI security decision; G-12 (images); the owner's authorization |

## 8. S-02 pre-flight package (A-11 §3; `tools/s02/`)

### 8.1 Plan as implemented

| Item | Value |
|---|---|
| Project | `pdr-s02-<6 hex>`, labels `pdr-spike=s02`, no parent, new (never reused) |
| APIs | cloudbilling, billingbudgets, sqladmin, iam, iamcredentials |
| Identities | `pdr-s02-admin` (roles/cloudsql.admin), `pdr-s02-client` (roles/cloudsql.client); owner gets Token Creator on both; no keys |
| Instance | `pdr-s02-pg`: POSTGRES_16, ENTERPRISE, db-custom-1-3840, us-central1, ZONAL, 10 GiB SSD, auto-increase **off**, backups **off**, PITR **off**, data cache off, `cloudsql.logical_decoding=on`, deletion protection off |
| Network | public IPv4 with **no authorized networks** and `connectorEnforcement=REQUIRED` (only IAM-authorized connectors such as the Auth Proxy reach it), `sslMode=ENCRYPTED_ONLY`; no VPC, no private IP, no NAT, no Compute Engine |
| Client | Cloud SQL Auth Proxy v2.28.2 (SHA-256 pinned, from the release notes), `--gcloud-auth` with impersonation of the client SA, 127.0.0.1:55433; psycopg 3.3.6 |
| Database users | `postgres` (cloudsqlsuperuser), `legacy` (upstream's owner, REPLICATION), `pdr_norepl` (negative control); passwords generated locally, sent in Admin API request bodies, one pgpass file (600), removed in cleanup |
| wal2json | Cloud SQL lists wal2json among supported decoding plugins [D]; effective availability measured in C04: passed (§8.7) [M] |
| Local helper | a PostgreSQL 16 container `pdrs02-lakehouse-catalog` (127.0.0.1:55434) as DuckLake catalog for upstream's CDC loader; removed in cleanup |
| Budget | BRL 2.50 on the project, alerts 50/90/100 % (notification, not a cap) |
| Watcher | `tools/s02/deadline.sh` (setsid), independent of the session |

### 8.2 Limits and cases

Deadlines from T0:

| Point | Time |
|---|---|
| Provisioning done | +25 min |
| No new case | +75 |
| Planned cleanup start | +80 |
| Watcher automatic cleanup | +90 |
| Planned end | +100 |
| **Window** (incl. cleanup) | **+120** |

From +120 to +150, cleanup is retried only, and it is an incident.

Bounds:

- stalled-slot case: at most 1 GiB of WAL and 10 min;
- disk: 10 GiB without auto-increase, which caps any runaway;
- data: upstream's synthetic generator at its defaults.

| Case | Content |
|---|---|
| C01 | version, wal_level, slots, senders, `max_slot_wal_keep_size`, role attributes |
| C02 | REPLICATION attribute, database owner, upstream schema |
| C03 | denied operations (slot without REPLICATION, read without grant, CREATE ROLE, ALTER SYSTEM) |
| C04 | wal2json v2 with upstream's options: actions B/I/I/U/C/B/D/C, LSN order, peek/get/advance/drop |
| C05 | `pg_switch_wal`, `CHECKPOINT`, `pg_checkpoint` without superuser |
| C06 | settable flags (Admin API flag list) |
| C07 | consumer interrupted and restarted: no loss, no duplicate, lag |
| C08 | upstream unchanged: generate, `cdc_legacy snapshot`, `simulate_changes`, `sync`, `slot-status` (initial load, CDC, ordering) |
| C09 | instance restart: slot and `confirmed_flush_lsn` kept; sync continues |
| C10 | stalled slot under a bounded write loop: retained WAL growth (GiB/h), recovery by sync |
| C11 | Cloud SQL adapter of S-03 checks 6–7: stop/start with post-condition, timings |
| C13 | drop every slot, verify none left |
| C12 | revocation: NOREPLICATION; `cloudsql.client` removed → time until new connections are refused (≤ 300 s observed) |

The level of each finding is kept: local PostgreSQL 16.16 [L] is distinguished from Cloud SQL [M].

### 8.3 Cost [E] (gross list prices, cost/prices.us-central1.json)

| Item | Rate | 2 h | 2.5 h (to the emergency end) |
|---|---|---|---|
| vCPU 1 × 0.0413 + 3.75 GiB × 0.007 | 0.0676/h | 0.135 | 0.169 |
| SSD 10 GiB × 0.000232877 | 0.0023/h | 0.005 | 0.006 |
| Backups | off | 0 | 0 |
| Restart and stop/start (C09, C11) | billed while running; stopped time bills storage only [D] | included | included |
| Network (proxy, a few MB) | — | < 0.01 | < 0.01 |
| Total | | **≈ 0.15** | **≈ 0.18** |
| Failure cases | a second provisioning attempt (+0.07), the window to +150 min | | **≤ 0.25** |

The USD 0.50 envelope covers:

- provisioning;
- storage;
- execution, including restarts and stop/start;
- failures and a full rerun of provisioning;
- deletion: the instance stops billing when deleted [D];
- residuals: nothing is retained with backups off, and the project is deleted.

Combined authorized exposure: 2.17 + 0.50 = **2.67** ≤ 7.00, not counted as spent.

### 8.4 Destructive operations and the residual race (A-11 §3.7)

Before deleting the instance, `cleanup.sh` checks:

- the exact project id pattern, label and parent;
- that the S-02 instance is the **only** instance in the project, by exact name and label;
- then it journals an intent.

Cloud SQL `instances.delete` accepts no etag or generation precondition [D]. Between the check
and the call, another actor could in principle change the instance. That residual window is
**not** closed by the check; it is bounded by the project being temporary and holding nothing
else. There is no lease in a spike project.

### 8.5 Success and interruption criteria

**Success:**

- C01–C11 and C13 run, each case with an outcome;
- the cleanup inventory shows no instance, backup, operation or service account;
- the project is DELETE_REQUESTED and billing is off.

**Interruption** (stop new cases, go to cleanup):

- any resource outside the plan appears;
- the connectivity needs anything beyond the plan;
- a deadline passes;
- an unexpected cost signal;
- any credential appears in output.

### 8.6 Run sequence (rehearsed offline 2026-12-12)

This sequence starts only after the reconciliation (§9) meets every A-11 §3.2 condition. All
commands use the isolated configuration `~/.config/pdr-s02-gcloud`, never the default one.

| Step | Command | Gate |
|---|---|---|
| 0 | `gcloud auth login` in the isolated configuration, run by the owner in their own terminal (`! <command>`); no code or token passes through the chat | owner |
| 1 | `spike.py init --account … --billing-account …` (local state only) | — |
| 2 | `spike.py plan`, reviewed against §8.1 | — |
| 3 | `setsid nohup tools/s02/deadline.sh <project> <billing-account> &` (T0) | before any resource |
| 4 | `spike.py preflight` (read-only); every check OK, otherwise stop | — |
| 5 | `spike.py provision` (until +25 min). Order: project → billing link → APIs → service accounts → bindings → **budget** → instance → Admin API users → proxy | stop on any error |
| 6 | `spike.py inventory --label provisioned` | — |
| 7 | `spike.py cases` (C01–C11, C13, C12; no new case after +75 min) | — |
| 8 | `tools/s02/cleanup.sh <project> <billing-account>` at +80 min at the latest (the watcher runs it at +90) | never skipped |
| 9 | `spike.py inventory --label after-cleanup`; owner checks Billing > Budgets that `pdr-s02-spike` is gone | — |
| 10 | evidence (`docs/evidence/v0.4.0/s02/`, redacted), journal, ledger: S-02 cost **pending** until billing shows it | — |

Offline rehearsal results [M]:

- **Plan.** Generated from synthetic state; it matches §8.1.
- **Changed after the rehearsal: budget before the instance.** The budget is now created before
  the instance, the only resource that costs money. If budget creation fails, provisioning
  stops before the instance (fail closed). Before, the budget came last and a failure was only
  recorded.
- **`cleanup.sh` against a fake gcloud** (`tests/fixtures/s02/fake_gcloud.py`):
  - order: instance → service accounts → budget → project;
  - refusals delete nothing: missing label, a parent, a second instance, wrong instance label;
  - a project already deleted is accepted as done;
  - a failed instance deletion does not stop the project deletion;
  - pgpass is removed in every case.
- **`deadline.sh` with deadlines divided by 1800:**
  - cleanup start, automatic cleanup and exit work when cleanup succeeds;
  - when cleanup keeps being refused: retries, then "WINDOW PASSED", then "EMERGENCY END" (exit 1).
  - The test hooks (`PDR_S02_DEADLINE_DIV`, an integer ≥ 1, and `PDR_S02_TICK`, 1–30 s) can only
    bring deadlines earlier.
  - The watcher now also refuses non-S-02 project ids.
- **Budget residue.** The inventory now lists the budget while the project exists. After the
  project is deleted it cannot be listed through it, so the owner checks it in the console.
- **Not rehearsed:**
  - the real gcloud, Admin API, proxy and Cloud SQL behaviour, which is what S-02 measures;
  - cases C01–C13 against a database (the local reference [L] is the earlier drill).

### 8.7 S-02 results (run 2026-12-12) [M unless marked]

**Classification (owner, A-12):** operationally concluded, with partial technical validation.

- 7 passed: C01, C02, C04, C07, C08, C09, C11;
- 3 observed: C05, C06, C10;
- 1 failed: C03;
- 2 not measured: C12 (revocation time), C13.

C03, C12 and C13 are not reclassified. The results and evidence below are the original ones.

Evidence: `docs/evidence/v0.4.0/s02/`. All files are redacted: no project id, number, account,
billing account, service account e-mail, IP or secret.

**Timeline** (T0 = watcher start 23:19:03Z):

| Point | Time | From T0 |
|---|---|---|
| Project created | 23:19:23Z | +0.3 min |
| Budget created (after one retry) | 23:21:25Z | +2.4 |
| Instance requested | 23:22:17Z | +3.2 |
| Instance RUNNABLE (creation 4 min 20 s) | 23:26:37Z | +7.6 |
| Provisioned (labels, database, users) | 23:27:11Z | +8.1 |
| Cases done | 23:50:55Z | +31.9 |
| Cleanup done (instance deletion 1 min 42 s) | 23:53:16Z | +34.2 |
| Watcher exited | 23:53:34Z | +34.5 |

The run ended at +34.5 min, against a 120 min window; the watcher never had to act.

**Configuration observed:**

- us-central1-f;
- PostgreSQL 16.16;
- db-custom-1-3840, 10 GiB SSD, auto-resize off, backups off;
- `wal_level=logical`, `max_replication_slots=10`, `max_wal_senders=10`,
  `max_slot_wal_keep_size=-1`;
- connector enforcement REQUIRED, ENCRYPTED_ONLY, no authorized networks;
- `postgres` is not a superuser (member of `cloudsqlsuperuser`).

**Cases:**

| Case | Outcome | Finding |
|---|---|---|
| C01 | passed | settings above |
| C02 | passed | REPLICATION attribute and upstream schema in place |
| C03 | **failed** | `legacy`, created through the Admin API, could `CREATE ROLE`. Admin-API users are members of `cloudsqlsuperuser` (CREATEROLE, CREATEDB), unlike the local drill. The three other operations were denied (42501). Upstream's user should be created by SQL as a plain role |
| C04 | passed | wal2json format-version 2 with upstream's options: create, peek, get, advance, drop, ordering |
| C05 | observed | `pg_switch_wal` is denied even to `postgres`, and the grant is refused. `CHECKPOINT` works for `legacy` after `GRANT pg_checkpoint`, and so does `pg_logical_emit_message`. The upstream drill's `pg_switch_wal` needs adaptation on Cloud SQL |
| C06 | observed | flags settable: `max_slot_wal_keep_size` (102 400 – 10 485 760 MB, no restart), `wal_sender_timeout`; `max_replication_slots`, `max_wal_senders` and `cloudsql.logical_decoding` need a restart; `wal_keep_size` is not settable |
| C07 | passed | consumer interrupted and restarted: no loss, no duplicate |
| C08 | passed | upstream code unchanged (generate, snapshot, 200 changes, sync, slot-status) through the proxy, in 200 s |
| C09 | passed | restart: operation 12.6 s, reachable 0.9 s later, slot and `confirmed_flush_lsn` kept, sync rc 0 |
| C10 | observed | stalled slot under the bounded write loop: retained WAL grew about 4.05 GiB/h over 604 s (status `reserved`); after sync, 25 976 bytes retained |
| C11 | passed | adapter stop 49.1 s, start 213.3 s; while stopped, the connection timed out; reachable 0.8 s after start; slot kept |
| C13 | **not verified** | the case reported "unreachable", but the proxy accepted connections at that time. The case treated every database error as unreachable, so the real error is unknown. The slots ended with the instance (deleted; no instance left) |
| C12 | partly measured | NOREPLICATION took effect: slot creation was denied (42501). **Revocation time not measured.** The query that followed the start of the new proxy failed before the proxy was listening, and it was counted as a denial after 1.0 s: a method artifact, not a result |

**Found in the run and fixed:**

- `gcloud sql instances create` (595) has no `--labels`. Labels are now set through the Admin API
  once the instance is RUNNABLE, and checked before anything runs; cleanup requires them.
- The proxy's `--gcloud-auth` runs `gcloud` from PATH. The isolated SDK is now put first; no
  case had run.
- Budget creation failed once with `USER_PROJECT_DENIED`, right after the Budgets API was
  enabled (propagation). The fail-closed order stopped provisioning before the instance. The
  retry 90 s later succeeded.
- C12 and C13 method (offline fix, with tests):
  - C12 now waits for the new proxy's listener and counts a denial only when the proxy log
    shows an authorization refusal;
  - C13 records the real error.

**Not repeated.** C12's revocation time and C13 would need a new provisioning, which is a new
campaign; that decision belongs to the owner.

**Cleanup verified:**

- inventory after cleanup: project DELETE_REQUESTED, billing disabled;
- no instance; both service accounts deleted; budget deleted (rc 0); pgpass removed;
- no local proxy, watcher or catalog container left.

The budget can no longer be listed through the deleted project. The owner checked the console
(Billing > Budgets & alerts) and confirmed `pdr-s02-spike` is gone (2026-12-13T00:29Z, manual
confirmation, A-13 §4).

**Cost:**

- instance billed from about 23:22Z to 23:53Z (≈ 31 min, about 4 min of it stopped):
  ≈ USD 0.04 [E] at the §8.3 list rates;
- billed: **pending**, read after the billing delay;
- envelope USD 0.50.

**Evidence not collected** (A-11 complement on evidence):

- metrics and audit events: they would need the Monitoring or Logging APIs, which were not
  enabled (not authorized to enable new APIs);
- billing for S-02: pending.

### 8.8 WAL retention under a stalled slot (C10): measurement and extrapolation

**Measured [M].**

- Setup: one logical slot not consumed, under the case's bounded write loop, on
  db-custom-1-3840 with a 10 GiB SSD.
- Retained WAL grew from about 4 MB to about 0.68 GB over 604 s, close to linear: about
  **4.05 GiB/h** for that write rate.
- `wal_status` stayed `reserved`. After one sync, 25 976 bytes remained retained.

**Not measured.** Other write rates, longer durations, the disk-full behaviour, and the effect of
`max_slot_wal_keep_size`.

**Extrapolation [H], not measured.**

- At the same rate, the 10 GiB disk (without auto-resize) would fill in roughly 2–2.5 h, after
  data and base WAL. With auto-resize on, storage would grow without a bound and be billed.
- The rate scales with the write workload: 4.05 GiB/h describes this loop, not upstream's
  workload.

**Guardrail and watchdog evaluation (proposal, not implemented).**

- `max_slot_wal_keep_size` is settable without a restart (C06), but its minimum on Cloud SQL is
  102 400 MB (100 GiB). On a 10 GiB instance it cannot cap retention below the disk size: it is
  not a guardrail there.
- Candidate guardrail: keep storage auto-resize off in spike and campaign instances (already the
  plan), so a runaway hits a fixed ceiling instead of growing cost.
- Candidate watchdog check: read `pg_replication_slots` (retained bytes, `wal_status`, `active`)
  through the existing read-only path.
  - Alert at a fraction of free disk.
  - At a second threshold, propose dropping inactive slots: report-only first, an action only
    under its own gate.
  - Needs a database identity and connectivity for the watchdog, so it is part of S-02B and
    G-11 planning.
- To validate in S-02B: the rate at upstream's own write workload, and the free-disk threshold
  timing.

### 8.9 S-02B — complementary campaign (backlog, NOT authorized)

Scope (owner, A-12):

| Goal | Approach | Acceptance |
|---|---|---|
| Least-privilege PostgreSQL users | compare creation through the Admin API (cloudsqlsuperuser membership) with `CREATE ROLE … LOGIN REPLICATION` run by `postgres`, and with IAM database authentication | upstream's CDC user has no CREATEROLE/CREATEDB; C03 passes with every denial |
| `cloudsqlsuperuser` and CREATEROLE | which attributes the role grants; whether membership can be revoked; what `postgres` can and cannot grant | documented attribute matrix [M] |
| Revocation time | C12 with the fixed method (listener ready; denial counted only on an authorization refusal in the proxy log), repeated, IAM removal and NOREPLICATION separately | distribution of times [M]; within 300 s or recorded as not observed |
| Slot removal | C13 with the real error recorded; drop as `postgres` and as the slot owner | no slot left, verified before access is revoked |
| WAL growth protection | §8.8: upstream workload rate; disk-threshold watchdog check in report-only mode | rate [M]; alert fires before a set fraction of disk |
| Evidence | §8.10 requirements decided before the run | collected before project deletion |

Estimate [E], gross list prices (§8.3 rates):

- one instance about 1 h: ≈ USD 0.08;
- with a failure and reprovisioning: ≤ USD 0.20;
- proposed envelope **USD 0.50**, window 2 h including cleanup;
- line exposure if authorized: 2.67 + 0.50 = 3.17 of 7.00.

Same controls as S-02: temporary project, watcher, budget first (fail closed), cleanup and
inventory. Not authorized; needs its own owner decision.

### 8.10 Evidence gaps: requirements for the future Experimental Evidence Framework (planning only)

The S-02 artifacts in `docs/evidence/v0.4.0/s02/` are kept unchanged as source material for the
framework. The framework is **not** implemented in this release.

| Gap | Needs | Cost [P] | Sanitization | Timing |
|---|---|---|---|---|
| Utilization metrics (CPU, memory, disk, WAL, connections) | Cloud Monitoring API (`monitoring.googleapis.com`) enabled in the spike project; read role (`roles/monitoring.viewer`) for an impersonated identity | API read pricing and quotas to be checked; never assumed free | metric labels carry project id and instance name: redact | read before project deletion; a deleted project's metrics are not readable |
| Audit events (admin activity: create, patch, delete, IAM) | Cloud Logging API; `roles/logging.viewer` (admin activity), `roles/logging.privateLogViewer` only if data-access logs are in scope (off by default, cost when on) | log storage and read pricing to be checked [P] | principal e-mails, caller IPs, user agents, resource names, request bodies: redact or drop | export or read before project deletion |
| Definitive billing | owner reading in Cloud Billing Reports (no export, as now) | none to query | billing account, project ids | after the billing delay and the period close |

Each new API or role is a change to the spike's permission set and needs the owner's approval
before a campaign uses it.

## 9. Financial reconciliation procedure (A-11 §2)

There is no read-only API for per-project actual cost, and a billing export is not allowed. The
owner reads the **Cloud Billing Reports** page and supplies figures (never credentials). The
reading must be taken at or after **2026-12-12T22:42Z** (19h42 Brasília). Settings:

- billing account of the spikes;
- time range: 2026-12-11 to the day of the query;
- filter: projects = the G-08 project, then the S-01 project (ids not written in public files);
- group by: service;
- "Promotions and others": shown.

Per project, the owner records:

- gross cost;
- credits (as a positive amount);
- discounts;
- net;
- cost per service;
- the dates covered;
- the note shown about data freshness.

`tools/cost/reconcile.py` validates and records each reading:

- not before the authorized time;
- gross − credits − discounts = net;
- the services add up;
- the BRL→USD rate has a source and a date;
- zero only with explicit evidence;
- an incomplete reading stays `pending`.

Project state is checked read-only (`projects describe`), never restored.

### 9.1 Provisional reconciliation, 2026-12-12 (owner's reading) [M, provisional]

| Field | Record |
|---|---|
| Source | Cloud Billing Reports, read manually by the owner; no export, no API, no infrastructure |
| When | 2026-12-12, after the authorized window. The exact time was not given, so it is recorded at the time it was reported (23:13Z) |
| Period, currency | 2026-12-10 to 2026-12-12, BRL |
| Filters | the G-08 and S-01 projects only, both selected; My First Project excluded; savings: all |
| Grouping | by project. This differs from the §9 setting (by service); with no rows, a service breakdown is not available |
| Observed | R$ 0.00 and no detailed charge for either experiment; credits and discounts not identified |
| Not attributed | BRL 0.001562 belongs to My First Project only |
| Decision (owner) | accepted as sufficient for the S-02 financial gate only; the definitive cost stays **pending**, never zero |
| Recorded | `tools/cost/reconcile.py` with `complete=false`: both ledger entries stay `pending`, with the reading kept as an observation (`provisional_reconciliation`) |
| Limitations | billing data can be delayed; manual reading; the BRL→USD rate is the budget hypothesis [H] and is not applied to a zero observation |
| Next reading | not before 2026-12-15T23:13Z (72 h) and after the December 2026 billing period closes |

## 10. SD-02 (A-11 §15)

Re-checked 2026-12-11 on PyPI: Checkov 3.4.14 is still the latest and still pins
`asteval==1.0.6`; asteval 1.0.10 has the fix. There is **no official fix**. The temporary,
isolated exception stays as in doc 25. The S-02 tooling runs from a separate environment without
Checkov. SD-02 is re-evaluated before any real WIF.

## 11. Article findings to record (A-11 §17)

- **Security of credentials.** Guard bypasses and their limits (§2). [S]
- **Early renewal.** Effective 3 225 s of a 3 600 s token after cumulative margins (§1). [S]
- **Effective expiry and revocation limits.** S-01 values, unchanged. [M]
- **Multipart and cleanup.** Cost of leaving uploads, from parts × size × time (§3). [E]
- **Image security.**
  - A patch release (Tomcat 10.1.62) added a Critical. [M]
  - A shipped-but-unloaded agent is a finding until removed. [M]
- **Generator separation.** Unchanged.
- **Regression method.** The upstream provider check is not re-runnable on the same state;
  export restart has a documented race that shows on both images (§6.5). [M]
- **Output detection by wall clock.** File modification times come from the kernel's coarse
  clock. Comparing them with `time.time()` missed outputs written within milliseconds of a
  step's start (4 in 80 suite runs; 0 in 120 after the switch to a stat snapshot). [M]
- **Fail-closed ordering.** In the S-02 plan the budget came after the instance and its failure
  was only recorded; the offline rehearsal moved it first, fail closed (§8.6). A budget alerts;
  it does not cap spend. [S]
- **Multiset equivalence.** The method is tested on synthetic multiplicity (§4). [S]
- **Logical replication on managed PostgreSQL.** Cloud SQL vs local differences (§8.7):
  - Admin-API users carry CREATEROLE;
  - `pg_switch_wal` is unavailable;
  - `max_slot_wal_keep_size` is settable;
  - wal2json and the upstream CDC code work unchanged. [M]
- **Times.**
  - Development: effort.md.
  - S-02: provisioning 8.1 min, cases 23.8 min, cleanup 2.3 min, total 34.5 min (§8.7). [M]
- **Reconciled costs** [P].

Nothing here claims one cloud is better than another without equivalent campaigns.
