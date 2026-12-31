# Project status

**Update 2026-12-31 (the GCP work pauses).** Nine reviewed changes entered the project in this round, all prepared and tested without the cloud. Global progress stays at about 45%: work that needs no cloud is at 96%, checks of images and of the security gate at 33%, and real operation in the cloud at 5%. These changes remove obstacles, but none of them is a cloud test.
Nothing runs and nothing was spent in this round. The next steps, what is missing and what it may cost are written down. R1 stays blocked ([doc 111](111-pause-and-resumption.md)).

**Update 2026-12-31 (the program for the next database test is written, and tried without the cloud).** It runs the steps in order, stops by itself, and always asks for the cleanup. We tried it with invented failures: network lost, computer off, unclear answers, missing permissions, time over. In each one the test's database was deleted, except when the computer and both automatic shutdowns fail together.
This says how the program decides, not how the cloud behaves. The part that talks to the real cloud does not exist yet. Nothing was spent. Global progress stays at about 45%. R1 stays blocked ([doc 110](110-s02b-driver.md)).

**Update 2026-12-30 (two decisions on the next database test).** The owner accepted the idea of a second automatic shutdown that works with the computer off. It is described in detail, can delete only the test's own database, and loses its right after two and a half hours. It was not created. The connection program was updated and its file matches the publisher's; it was not run.
One program is still missing before the test: the one that runs its steps. Nothing was spent and nothing ran in the cloud. Global progress stays at about 45%. R1 stays blocked ([doc 108](108-s02b-offline-review.md)).

**Update 2026-12-30 (the next database test is better prepared, not authorized).** We reviewed the plan of a short test in the cloud. One part did not fit in its time, and the automatic shutdown did not exist for this test. Both are corrected and tried on this computer with a stand-in for the cloud.
We also propose a second shutdown that works with the owner's computer off. Prices did not change; the worst case is about USD 0.30 to 0.39. Nothing was spent and nothing ran in the cloud. Global progress stays at about 45%. R1 stays blocked ([doc 108](108-s02b-offline-review.md)).

**Update 2026-12-30 (what to do when we do not know if data was saved).** If the connection drops at the very moment of saving, the program is told "failed" even when the data was saved, and may then delete its own files. We wrote the rules for that case: ask first, never guess, and never delete a file that is in use.
They were tested on this computer with a simplified stand-in, not with the real engine and not in the cloud, so this risk stays open. The automatic tests now take about one minute instead of three. Global progress stays at about 45%. R1 stays blocked ([doc 107](107-lost-commit-reply.md)).

**Update 2026-12-30 (the correction of our security check is in; faster automatic checks wait for review).** The corrected check is now part of the project. Four things are still missing before any DuckDB candidate: recognising every hidden library, proving versions, proving that the scanner has data for each part, and identifying the program files of the official Python image.
Separately, the automatic tests that run on every change now finish in about one minute instead of three, by using all processors of the same machine. No test is left out. Global progress stays at about 45%. R1 stays blocked ([doc 106](106-ci-duration.md)).

**Update 2026-12-30 (the gap in our security check is corrected, waiting for review).** The check now reads the files themselves and compares them with the list of parts. It also asks the scanner a question with a known answer, because silence may only mean that the scanner has no data.
The case that used to be approved by mistake is now refused. The present DuckDB candidate would be refused too, and needs more than a longer list. No real run was made. Global progress stays at about 45%. R1 stays blocked ([doc 105](105-inventory-and-coverage.md)).

**Update 2026-12-30 (work resumes, with a gap found in our own security check).** A read-only review found that the automatic check would have approved the DuckDB candidate although a library hidden inside it has a flaw known to be exploited. The check trusts the list of parts it receives and does not compare it with the files.
Nothing was exposed: the candidate was never built, and approvals are off. Correcting the check is the next step, before any candidate advances. Global progress stays at about 45%. R1 stays blocked ([doc 104](104-resumption-analysis.md)).

**Update 2026-12-24 (the new test passed).** The new test ran once inside a real container, and every check passed: the isolation was in force, the automatic health check of the image stayed off, and the approver saw everything except one value that is hidden on purpose.
The permissions and the two temporary exceptions are being removed. Global progress stays at about 45%. R1 stays blocked ([doc 103](103-policy-1-5-11-window-e-closed.md)).

**Update 2026-12-24 (a short time window is prepared for the new test).** Today's list of known flaws has two new serious ones in a database library inside the test's base image. The test does not use that library: this was checked in the files of all 35 packages, without running them. The owner accepted this for this test only, and only for today.
The window lasts until noon in Brasília, for one run with two approvals. It opens only if the owner merges it. Global progress stays at about 45%. R1 stays blocked ([doc 102](102-policy-1-5-10-run-window-e.md)).

**Update 2026-12-24 (the new recipe is in its place, still switched off).** The recipe of the new test is now in the repository, exactly the one that the rules approve, byte for byte. Nothing can run: a real test needs a new time window, which is not authorized yet.
Global progress stays at about 45%. R1 stays blocked ([doc 101](101-recipe-of-probe-version-4.md)).

**Update 2026-12-24 (the new recipe is approved in the rules, still switched off).** The security rules now name the exact recipe of the new test, and no longer the old one. The recipe itself comes in the next step, after the owner's review. Nothing can run yet. One limit is written down: the test will show that the image's automatic check was declared, switched off and not seen running, but not that Docker would have run it otherwise.
Global progress stays at about 45%. R1 stays blocked ([doc 100](100-policy-1-5-9-probe-recipe.md)).

**Update 2026-12-24 (a new version of the small test, prepared).** The isolation test now also shows two recent protections at work: an automatic check that an image brings with it does not run, and a setting not known to be harmless stays hidden from the approval text.
Each has a control that proves the test could see the opposite. Offline work only. The next real test is planned as one run with two approvals, and is not authorized yet. Global progress stays at about 45%. R1 stays blocked ([doc 99](99-probe-version-4.md)).

**Update 2026-12-24 (cleaner output, fewer surprises, proposed).** When a long output is shortened before being published, the shortening can no longer uncover part of a password or key. An automatic check that an image may bring with it no longer runs, and the values
of its settings are shown only when known to be harmless. Offline work only. One short test of all recent changes is planned before R1, and is not authorized yet. Global progress stays at about 45%. R1 stays blocked ([doc 98](98-cuts-health-check-hidden-values.md)).

**Update 2026-12-23 (what the approver sees, proposed).** Before approving, the owner will see exactly what a container is going to run, and anything that cannot be shown completely, or looks like a secret, is refused. A slow step that a hostile error message could
exploit was corrected: from 154 seconds to about 2. The permissions of the last test are removed. This changes the gate, so a short new test is proposed before R1. Global progress stays at about 45%. R1 stays blocked ([doc 97](97-what-the-approver-sees.md)).

**Update 2026-12-23 (the isolation test passed).** The corrected test ran twice inside a real container, with the same result: all eleven protections were in force. An approval given for one attempt was refused in another, as it must be. The permissions
are being removed. Global progress goes from 42% to about 45%. R1 stays blocked ([doc 96](96-policy-1-5-8-window-d-closed.md)).

**Update 2026-12-23 (a new test window, proposed).** A change is ready for the owner's review that would open, until 03:20 in Brasília on 24 December, the permissions to run the corrected isolation test. All checks are done again; nothing from the
earlier run counts. Until the owner merges, nothing can run. Global progress stays at 42% ([doc 95](95-policy-1-5-7-run-window-d.md)).

**Update 2026-12-23 (the test was corrected).** The permissions of the last window are removed. The isolation test now examines every place, demands a second proof where the system's answer is ambiguous, and treats any wrong write as a failure.
It has not run in a container again; that needs a new window. Global progress stays at 42% ([doc 94](94-probe-version-3-is7.md)).

**Update 2026-12-23 (the test ran, and stopped early).** The small isolation test ran once inside a real container. Ten of its eleven checks confirmed the protections. One could not decide, because the test did not know a harmless answer of the
system. By the rules set beforehand, the campaign stopped there and does not count as passed. The permissions are being removed. Global progress stays at 42% ([doc 93](93-policy-1-5-6-window-c-closed.md)).

**Update 2026-12-23 (a short test window, proposed).** A change is ready for the owner's review that would open, for a few hours, the permissions needed to run the small isolation test. During that time no other image can be built. Until it is
approved, nothing can run; when the time ends, everything is refused again. Global progress stays at 42% ([doc 92](92-policy-1-5-5-run-window-c.md)).

**Update 2026-12-23 (a stricter test).** The small test program that will check the isolation from inside was rewritten. It no longer takes any failure as proof: each protection must be declared, must stop the forbidden action with
its own specific error, and the same action must work where it is allowed. Anything else counts as "not proven". Offline work only: no image was built or run. Global progress stays at 42% ([doc 91](91-probe-version-2.md)).

**Update 2026-12-23 (controlled output and memory).** What an approved image writes is now limited and cleaned before it reaches the public log, its memory limit no longer allows
extra disk memory, and the exact command used to start it is kept as evidence. Images with two versions of their list of layers are refused. The base image of the next test was
checked and asks for no writable folder. Offline work only; global progress stays at 42% ([doc 90](90-container-output-swap-and-layers.md)).

**Update 2026-12-23 (safer images, clearer proof).** The security checks now refuse any image that could start with administrator rights, or whose user cannot be proven, and any image
that asks for its own writable folder. The next test run has written criteria to prove the isolation from inside. A review found eight other points, recorded and not yet
corrected. Offline work only; global progress stays at 42% ([doc 87](87-sg3-user-and-volumes.md), [doc 88](88-image-and-isolation-review.md), [doc 89](89-probe-isolation-criteria.md)).

**Update 2026-12-23 (clearer refusals, private temporary area).** When the security checks refuse an image, they now say which known flaws caused it, without changing what is refused.
An approved image also gets a small private work area in memory, where nothing can be executed. Both were tested offline only; no image was built or run. Global progress stays at
42% ([doc 86](86-sg1-refusal-list-and-tmpfs.md)).

**Update 2026-12-23 (direction decided, next steps ordered).** The newer database program is the chosen direction for the next version shared by all clouds; the present version is
kept for now. The rule for proving that a known flaw is absent or corrected was accepted as an idea, but is not in use: the stricter rule still applies. The work that does not depend
on that change was put in order, starting with a small improvement of the security checks. Global progress stays at 42% ([doc 85](85-independent-gcp-sequence.md)).

**Update 2026-12-23 (ways forward for the database program).** Official sources confirm that the flaw is critical and exploited. Three ways to correct it were compared
on paper. The advice is to adopt the newer version first in the original project, so that the clouds stay comparable. An alert describes the same flaw in the original and AWS
projects, and nothing was changed in them. Global progress stays at 42%, and the main image stays suspended ([doc 83](83-duckdb-options.md)).

**Update 2026-12-23 (contents of the main experiment image read).** The source files were read without running them. The database program planned for
the main image contains a known flaw that is being exploited elsewhere, already fixed only in a newer version. The security checks would refuse
the image, as they should. Three more problems in the recipe were found. A proposed document lists the libraries, the options and a first measure of
global progress, about 42%. The image stays blocked ([doc 82](82-r1-static-inventory.md)).

**Update 2026-12-23 (preparation of the main experiment image).** The protection of the security checks is in place. A review on paper found ten
problems in the recipe of the main image, among them an old base and a library that no longer receives fixes. A proposed document has a solution
for each and the order of the next steps. Nothing was built or changed, and the image stays blocked ([doc 81](81-r1-preparation.md)).

**Update 2026-12-23 (protection of the security checks themselves).** A proposed change makes every run first confirm that the code of the
security checks, and the file that starts them, are exactly the approved ones, before anything is downloaded or built. The owner has
already changed the one file that only the owner can change. The main experiment image stays blocked ([doc 80](80-gate-pin.md)).

**Update 2026-12-23 (automatic signature tests).** The test period is closed. The check that did not pass keeps that result; the owner
accepted the remaining risk for this experiment only, and a new check was added for future runs. A proposed change makes the automatic
checks really run the four signature tests, and fail if they are skipped. The main experiment image stays blocked
([doc 79](79-v2-3-disposition-and-ci-crypto.md)).

**Update 2026-12-23 (test campaign finished).** The test image was built three times with the same result and ran once, isolated, only
with the owner's exact approval. Approvals with a wrong, old or reused comment were refused. One planned check did not pass, because
GitHub does not list earlier approvals after a repeated attempt. A proposed change closes the test period. The main experiment image stays
blocked ([doc 78](78-policy-1-5-4-window-b-closed.md)).

**Update 2026-12-23 (second test period, ready to be opened).** A proposed policy opens a new limited period, until 2026-12-24 at
06:20Z (03:20 in Brasília), to build and check the test image. It starts nothing: each run and each step still needs the owner's
approval, and only the exact reviewed version of the code may be used. Two security improvements were recorded as conditions
for the later main experiment image ([doc 77](77-policy-1-5-3-run-window-b.md)).

**Update 2026-12-23 (cause of the refusal handled).** The test period was closed. The refused files are most likely five standard
system files that the supplier's tool puts in every image. A proposed change accepts exactly those five and still refuses any
other. The remaining checks were reviewed against the new image format, and no other predictable obstacle was found. Nothing was
downloaded, built or run; a new test period needs the owner's decision ([doc 76](76-sg3-device-files.md)).

**Update 2026-12-23 (first test run stopped; period closed).** The first run on the new base was refused by one of the safety checks,
because the image contains special system files that the check does not accept. Nothing was scanned or executed, and the
planned validation did not happen. A proposed policy closes the test period while the cause is studied
([doc 75](75-policy-1-5-2-window-a-closed.md)).

**Update 2026-12-23 (first test run, ready to be opened).** A proposed policy opens a limited period, until 2026-12-24 at 06:20Z
(03:20 in Brasília), in which the test image may be built and checked. It starts nothing: each run and each step still needs the
owner's approval. Automatic checks do not yet verify the digital signature of the base; that was done locally
([doc 74](74-policy-1-5-1-run-window-a.md)).

**Update 2026-12-23 (test image ready for review).** The new recipe of the test image is proposed. Its base was confirmed to
come from its supplier, by checking the digital signature, and its known vulnerabilities were assessed one by one: none is
critical or known to be exploited. No image was downloaded, built or run. The first test run needs two more steps by the
owner, and the evidence is valid until 2026-12-30 ([doc 73](73-probe-recipe-and-triage.md)).

**Update 2026-12-23 (new base for the test image).** A proposed policy allows the test image to be built, later, on a
smaller base with fewer known vulnerabilities, and withdraws the permission for the old one. It opens nothing by itself:
approvals stay disabled. The evidence for some vulnerabilities is valid for 7 days, so the next steps must be scheduled
close together ([doc 72](72-policy-1-5-0-probe-base.md)).

**Update 2026-12-23 (vulnerabilities without a known severity).** The security gate used to accept a vulnerability when
the scanner could not say how severe it was. A proposed change refuses each one until it is evaluated individually from
official public records; critical or actively exploited ones can never be accepted this way. The owner
has merged it. No image was built or run ([doc 71](71-unknown-severity-rule.md)).

**Update 2026-12-23 (run window being closed).** The test image cannot pass the security gate with its current base, so the
temporary permission for test runs has no use. A proposed change removes it before it expires and switches approvals off
again. It takes effect when the owner merges it. A new base for the test image is being studied separately. No cost.

**Update 2026-12-23 (test image findings assessed).** The 28 known High vulnerabilities of the test image's base were
assessed one by one. Seventeen have no fix yet and do not affect the test. Eleven have a fix and need an updated base. Newer
findings, two of them probably Critical, also block it. The test image needs another base before the next run; the owner
decides. No cost.

**Update 2026-12-23 (second probe run failed, fix proposed).** The build step now appears to work on the real runner, but
the vulnerability scanner could not write its database. Nothing was executed and the approval checks are still untested.
A fix awaits review. The review also found that the test image's base has known High findings nobody has assessed, which
the gate refuses by design; the owner must decide how to handle them before another run. No cost.

**Update 2026-12-23 (first probe run failed, fix proposed).** The owner opened the run window and the first test run
stopped while building the synthetic image. Nothing was executed, and the approval checks it was meant to test are
still untested. The build tool had no place to write its settings, and the runner's Docker needs a storage option that
is off by default. A fix for both, which also reports the reason for a failure without exposing secrets, awaits the
owner's review. No cost.

**Update 2026-12-23 (run window prepared).** A proposed policy change would open one time-limited window for the first
real test runs: it switches approvals on and lets one pinned scanner work with one exact vulnerability database, until
2026-12-24 06:20 UTC. After that everything is refused again without any action. It takes effect only if the owner
merges it, and each run still needs the owner's two approvals. An old database file was confirmed to stay online after
a newer one was published. Nothing was downloaded, built or run. No cost.

**Update 2026-12-21 (pinned scanner database, offline).** The synthetic candidate's recipe is on `main`. The
vulnerability scan will now use one exact, pre-approved database file, fetched only from its official address. It
is checked by hash and date and refused if older than 24 hours at any point. A newer database no longer cuts a
campaign short, provided old files stay online, which is still being checked. Nothing was downloaded, built or run.
No cost.

**Update 2026-12-21 (policy 1.4.0, offline).** The security policy now names the synthetic test candidate's recipe
and the two exact base images a candidate build may fetch, and the trust file follows it. These are declarations
only: approvals are off and no scanner permission exists, so nothing can be fetched, built or run. No cost.

**Update 2026-12-21 (phase 0, offline).** Every image a candidate build needs is now fetched explicitly, by its
exact digest, and only when the policy allows it; the build itself can no longer download anything. The DuckDB
recipe has its final specification, and a tiny synthetic candidate exists to test the approval steps in minutes
instead of hours. Nothing was pulled, built or run. No cost.

**Update 2026-12-21 (trust anchor, offline).** The second approval environment exists, the two-step candidate
workflow is installed, and the trust file that names who may approve a run is now proposed for `main`. Nothing can
run yet: approvals stay off and the scanner has no permission. The next policy change must also update this trust
file. No cost.

**Update 2026-12-21 (images check, offline).** The image check could not accept a candidate's build recipe even
when the policy authorizes it exactly, because it only knew the project's own images. It now checks such a recipe
statically against its single authorization, and never builds it. The DuckDB recipe PR waits for this change.
No cost.

**Update 2026-12-21 (policy 1.3.0, offline).** The security policy now accepts the new approval format, allows the
extra vulnerability lookup, and authorizes building exactly one recipe: the DuckDB rebuild, by its file hash.
Approvals stay off and no scan or run is allowed, so nothing can execute yet. A new check forbids pipelines that
run on a timer; none existed. No cost.

**Update 2026-12-17 (contract 1.3, offline).** The approval contract now tells build inputs (such as source
archives) apart from what ends up in the image, so a candidate compiled from source can be approved without
weakening any check. For a library the vulnerability database cannot identify by name (CRoaring), a second
advisory lookup is required, tied to the exact source commit and proven to work by a known-affected control;
any doubt refuses. The same code serves the later Synthea and HAPI remediations. Nothing built or run. No cost.

**Update 2026-12-17 (R1 part 2, offline).** Every DuckDB source and build tool is now identified by hash, recorded
twice with identical results and matching the hashes their publishers list. The build recipe is written but not
run. A gap in the security contract stops any source-built candidate from passing approval; a fix is proposed.
No cost.

**Update 2026-12-17 (R1 DuckDB D, offline part 1).** The candidate run now refuses a wrong or reused approval
before spending a rebuild, and builds once per job while still comparing the two jobs' builds. The DuckDB recipe
is outlined; the exact source hashes still have to be recorded, which needs a download authorization. Nothing
was built or run; no cost.

**Update 2026-12-17 (R0, offline).** A generic, cloud-neutral pipeline can now build a candidate twice from the
committed source, refuse it if the two builds differ, and run every gate stage before producing the record.
No candidate is configured; nothing was built or run; no cost. ADR 0019 is approved conditionally.

**Update 2026-12-16 (A24A-SIGN.3-GH B2, offline).** Instead of a hardware key, the owner approves a candidate run
in a GitHub environment with a comment naming the exact image, run and attempt; the second job rebuilds the
image and refuses unless it is identical. Proposed in ADR 0019; not installed or enabled; nothing ran; no cost.

**Update 2026-12-16 (candidate workflow installed).** The candidate workflow is on `main`, but nothing can
run: there is no trust anchor or candidate pipeline, and approvals are disabled. No candidate was built or
run; no cost.

**Update 2026-12-16 (A24A-SIGN.3-GH option B).** Runner signatures now require the security key's presence
and user-verification flags. Those flags are covered by the signature and read without new cryptography
(doc 56 §5). Nothing is enabled, installed or run; no cost.

**Update 2026-12-16 (A24A-SIGN.3-GH fix).** No released OpenSSH can verify a security key's touch or PIN in
a signature check. The GitHub-runner path therefore refuses every signature until that can be verified
(doc 56 §5).

The owner reported a storage charge in a project outside the experiment. It is recorded separately and not
reconciled. No cloud call or cost.

**Update 2026-12-16 (A24A-SIGN.3-GH, offline).** The GitHub-runner boundary is implemented in code and
tests (doc 56):
- the owner's signature is bound to one run;
- the trust anchor lives on `main` with a rollback check;
- the candidate workflow is an inactive template.

No key, anchor, active workflow or approval exists yet; nothing was built or run; no cloud call or cost.

**Update 2026-12-16 (A24A-SIGN.R, offline).** The SIGN.2.1 gaps are closed in code and tests (doc 55):
- stage records are bound to their exact subject;
- the layer check can no longer be skipped;
- the threat model states the WSL interop path.

Approvals stay disabled; nothing was built or run; no cloud call or cost.

**Update 2026-12-16 (A1 transition: shared automation identity).**
- **Agent identity on GitHub:** the agent now acts as a dedicated machine account, shared by the AWS
  and GCP implementations (doc 54 §4).
- **Enforced by GitHub (negative tests passed):**
  - merges require an approval from someone other than the last pusher;
  - the agent cannot change workflow files;
  - gated environments need the owner's approval.
- **Open items:**
  - The PR #24 approvals have an indeterminate origin.
  - D3 and D4 are pending; D5 is residual, not accepted.
- **No local isolation is claimed.** No candidate artifact has run; no cloud call or cost.

**Update 2026-12-16 (A24A-HIST integrated; boundary direction).**
- **A24A-HIST:** PR #22 merged as `3f9611c` (`main` CI green).
  - The 132 findings are the classified historical baseline, without automatic exceptions.
  - 131 was an earlier category sum, one resource uuid short (doc 53 §2).
- **Boundary direction (doc 54):** no new local infrastructure.
  - Candidate artifacts go only to GitHub-hosted ephemeral runners, behind an enforced human approval.
  - Owner-performed merges are preferred.
  - The residual risks of the privileged local host are stated.
- **Nothing was implemented.** Approvals stay disabled; no cloud call or cost.

**Update 2026-12-16 (A-27 integrated; A24A-HIST).**
- **A-27:** PR #21 merged as `7e63209` (`main` CI green). Its decisions are approved conceptually only;
  the mandatory remediation activities are release plan row A-27-REM.
- **A24A-HIST (doc 53):** the 132 historical EEF-scan findings are reproduced with a pinned command and
  set hash at two commits.
  - All come from v0.1.0–v0.4.0 evidence.
  - Classes: 0 confirmed exposure, 46 proven false positives, 86 non-sensitive identifiers, 0 inconclusive.
  - No source was found for a count of 131.
- **Nothing was rewritten or suppressed.** No cloud call or cost.

**Update 2026-12-16 (A-26 integrated; A-27 phase 1).**
- **A-26:** PR #20 merged as `067ce0d` (`main` CI green). This came after a preventive interruption
  (phase 1.3) and a one-line documentary correction (phase 1.4).
- **A-27:** the static Synthea study (doc 52) finds that a FHIR-core-only update under HAPI 6.1 is not
  viable.
  - **Candidate:** HAPI 8.10.x with FHIR core 6.9.12, commons-text 1.10.0, FreeMarker 2.3.35 and a one-file
    import change.
  - **Contingency:** HAPI 8.12.1.
  - **Generator JRE:** the installed Debian build has documentary patch evidence for every applicable
    OpenJDK advisory CVE.
- **ADR 0018:** records DuckDB alternative D as a candidate only.
- **Nothing was run.** No cloud call or cost.

**Update 2026-12-16 (A-26 phase 1.1 and 1.2).** The PR #20 merge was interrupted: ADR number 0016 was already
cited on `main` for the preserved A-24a proposal, so the HAPI 9 ADR is now 0017. Alternative D is approved
only as the main DuckDB remediation candidate. In the same PR, `archive_inventory` gained a completeness
indicator (`complete`, `incomplete` or `rejected`, with reasons) and a strict mode. Its tool changes are
declared in a hand-written, cumulative registry (`docs/evidence/source-transitions.json`). The merge
awaits a new authorization. Nothing was run. No cloud call or cost.

**Update 2026-12-16 (A-25 phase 1.1, A-26 phase 1).** PR #19 merged as `80ab9f4`, with `main` ci green. The
HAPI 9 line is recorded as a remediation candidate only (ADR 0017). A-26 phase 1 (doc 51, branch
`duckdb-security-static-investigation`) is a static investigation of the DuckDB extensions:
- no official signed build, release or nightly, carries OpenSSL ≥ 3.6.4 or curl ≥ 8.23.0;
- libpq is PostgreSQL 18 (measured; the minor version only inferred), and CRoaring is compiled into ducklake;
- DuckDB 1.5.6 trusts only its own keys, so self-built extensions would need `allow_unsigned_extensions`.

The recommendation is to rebuild DuckDB 1.5.6 with the pinned extensions compiled in and fixed dependencies.
It is blocked until SIGN.3 and an owner decision. `archive_inventory.py` now fails closed on duplicate or
ambiguous entries. Nothing was run. No cloud call or cost.

**Update 2026-12-15 (A-24b phase 1.1, A-25 phase 1).** PR #18 merged as `bca92e1`, with `main` ci green.
A-25 phase 1 (doc 50, branch `hapi-security-static-investigation`) is a static investigation of the HAPI
FHIR Server:
- rc2's two remaining Spring MVC Critical findings have no open-source 6.2 fix;
- the Temurin JRE 21.0.12.1 is invisible to the scanner and falls within the range of two OpenJDK issues the
  vendor rates 9.1;
- the v8 line therefore cannot reach zero Critical;
- the only path is the HAPI 9 line, which needs an owner decision (ADR) and SIGN.3 before anything runs.

Nothing was run. No cloud call or cost.

**Update 2026-12-15 (A24A-SIGN.2.1, A-24b phase 1).** PR #17 merged as `73ce395` at head `67d9450`, with `main`
ci green (1101 tests). The owner adopted trust-boundary **alternative 1** for now: gate offline, approvals
disabled. A-24b phase 1 (doc 49, branch `generator-security-static-investigation`) is a static investigation:
- the 17 historical generator Critical findings are 5 advisories on 10 components;
- FreeMarker 2.3.31, embedded without Maven metadata, adds a Critical the scanner could not see;
- no official Synthea release fixes them;
- recommended phase 2: a reproducible rebuild of the v4.0.0 tag with fixed dependency lines, blocked from
  running until SIGN.3.

Nothing was run. No cloud call or cost. G-14 not authorized.

**Update 2026-12-15 (A24A-SIGN.2).** Branch `security-gate-operational-trust-offline` (doc 48), draft PR:
B1–B4 and items A–H implemented offline and tested with fixtures. Gate 1.2.0, policy 1.2.0 (additive),
authorization contract 1.1 (SG0–SG3 stage records bound), trust configuration 1.1 (strict, protected read,
single pins), rollback state, protected verifier package (standard library, isolated, identity by hash; **not
installed**), OCI manifest and platform resolver, per-action tool grants from the pinned policy only. SG5 blocks
(`trust_root_not_configured`). The agent is root-equivalent on this host (`docker` and `sudo` groups); the
operational boundary is an owner decision before SIGN.3. Approvals remain **disabled**. No installation, sudo,
container, pull or cloud call; cloud cost USD 0.00. G-14 not authorized.

**Update 2026-12-15 (A24A-SIGN.1.3).** PR #16 squash-merged as `36905c1` at head `30a4bc3`; post-merge `ci`
green on `main` (python 1066 collected, 1055 passed, 10 skipped, 1 expected failure; the 150-file S-02 content
check ran in the shallow checkout). **B5 closed.** Origin of the protected set reconciled (142 + 7 + 1 = 150
files, 7 698 771 bytes). B1–B4 open; SIGN.2 authorized offline. Approvals remain **disabled**. No cloud call or
cost. G-14 not authorized.

**Update 2026-12-15 (A24A-SIGN.1.1, A24A-SIGN.1.2).** PR #15 squash-merged as `00a0fde` (gate 1.1.0). Post-merge
`ci` `python` failed: the S-02 integrity test needed `febfc42`, absent from CI's shallow checkout. Fix on
`ci-s02-integrity-offline` (doc 47): a mandatory content check of the 150 S-02 protected files against a
committed SHA-256 manifest, with no git history needed, and the `S02_GATE_DIFF` history check kept as a
complementary check where `febfc42` exists. B5 is implemented on the branch; B1–B4 are pending in
SIGN.2. 1066 tests. Approvals remain **disabled**. No cloud call or cost. G-14 not authorized.

**Update 2026-12-15 (A-24a-R3.1, A24A-SIGN.1).** PR #14 squash-merged as `f5a6575` (Security Gate 1.0.0).
Signed-authorization infrastructure implemented offline (doc 46, gate 1.1.0): SSH signature verification,
trust configuration outside the clone (none configured), R1 DB age at execution, R2 platform and
manifest binding, R3 tool images only from the trusted policy, R4 evidence binding, R5 time source, R6
revocation. Approvals remain **disabled**; every gated execution path is still blocked. No cloud call or
cost. G-14 not authorized.

**Update 2026-12-15 (A-24a-R2.1, A-24a-R3).** PR #13 squash-merged as `febfc42`. Preventive security gate
implemented offline (doc 45): stages SG0–SG5, versioned contract and policy (zero Critical, no exception,
KEV, unknown components block, both scans, DB at most 24 h old at approval), execution-path inventory
with a CI tripwire, `reference_env.py verify --static`, explicit `images` states. Approvals are
**disabled** (authenticity not shown): every gated execution path is blocked. No cloud call or cost.
G-14 not authorized.

**Update 2026-12-14 (A-24a, A-24a-R1, A-24a-R2).** DuckDB extension packaging (A-24a) is **blocked by
the zero-Critical gate** (compiled OpenSSL 3.6.0 / curl 8.17.0: 18 Critical, 61 High; no exception). The
candidate ran before the gate was concluded (process deviation, diagnostic results only; doc 43 §3).
Investigation: doc 43 §4. Independent deliveries in one PR: offline checkpoint comparator (not in the
campaign), complementary scan analysis, records; proposals in doc 44. Complete work preserved locally on
`a24a-full-preserved` (`c307195`). No cloud call or cost. G-14 not authorized.

**Update 2026-12-14 (A-23.1).** PR #12 squash-merged as `e25b941` at head `71a9909` (tree equal;
`ci` and manual `images` green). Review: adversarial count 14 (10/2/2), normalizations sound;
checkpoint gap (`bronze._cdc_state` compared by schema and count only) assigned to A-24a.

**Update 2026-12-14 (A-23).** PR #11 merged as `e1231dc` (A-22.1). Offline matrix 0.5-02 on
`equivalence-matrix-offline` (doc 42): reproducible reference environment (`reference_env.py`;
reference image Python 3.12.16 = candidate's patch; hashed lock); local PostgreSQL/CDC and
lakehouse/dbt campaign, 2 independent rounds, 19 cases each, all equivalent; 30 rows: 8 equivalent
locally, 18 blocked, 1 inconclusive, 1 not executed, 2 not applicable; global verdict **not shown
equivalent**. 909 tests. No cloud call or cost. G-14 not authorized.

**Update 2026-12-14 (A-22).** PR #10 merged as `89d69d9` (A-21.3). Offline functional-equivalence
harness 0.5-01 implemented on `equivalence-harness-offline` (doc 41, `tools/equivalence/`): baseline
v3.10.0 `659ffa0` from a read-only copy, 30-row inventory, contract `pdr.equivalence/1.0`, comparators,
declared normalization rules, 30 simulated adversarial scenarios. First local run: 12 equivalent
(11 measured, 1 retrospective), 0 divergent, 1 inconclusive, 8 not executed, 11 blocked, 2 not applicable;
global verdict **not shown equivalent**. 0.5-02 not done. 869 tests. No cloud call or cost. G-14 not authorized.

**Update 2026-12-13 (A-21.2).** PR #9 was merged as `af00aaa` without the A-21.1 adjustments;
they are integrated by a new PR from `a21-1-integration` (cherry-pick of `bdc49b5`, plus
interrupted-publication recovery). 798 tests. Next activities after integration: 0.5-01, 0.5-02,
generator rebuild options, HAPI vulnerabilities (not authorized). G-14 not authorized.

**Update 2026-12-13 (A-21.1).** PR #9 reviewed for acceptance: atomic directory exchange and
restore-on-failure for safe publication; conservative writer identification and a stop deadline
bounded by the time cleanup needs; `audit-incomplete` records verified and unverified checks and a
follow-up; schedule corrected (operational +120, escalation +90, cleanup completion distinct);
watcher workstation dependence recorded as a decision before G-14; strategy B not authorized.
796 tests. G-14 not authorized.

**Update 2026-12-13 (A-21).** Offline hardening on `pre-g14-hardening` (one PR, not merged):
safe report publication (A201-F1), process isolation and cancellation (A201-F2), independent
post-cleanup audit as the owner (A201-F3), PG-WAL-01 stop confirmation, M09 in scope at lowest
priority, FinOps ledger methodology with the 2026-12-12 console observation (preliminary,
unattributed). Definitive runbook and pre-G-14 review in doc 39; G-14 proposal in doc 40. 789
tests. G-14 not authorized; earlier costs pending (not before 2026-12-15T23:13Z).

**Update 2026-12-13 (A-20.1).** PR #8 squash-merged as `d468ed8` and accepted on the integrated
tree: ci and manual `images` green on `main`; 737 tests (731 passed, 5 CI-mode skips, 1 expected
failure; 0 skips with DuckDB 1.5.6, with and without `pytz`); K1–K9 pass; kit 1.0.0 intact;
adapter 1.0.1. Three findings (A201-F1..F3) must be fixed before any authenticated use. Next
activity: pre-G-14 operational review, not started. G-14 not authorized; earlier costs pending.

**Update 2026-12-13 (A-20).** EEF-19 collectors and EEF-20 sanitization implemented **offline** on
`eef19-20-offline` (one PR, not merged), with the A-19.1 record. S-01 test failure root-caused (a
silent `pytz`-dependent log dump) and fixed. Simulated S-02B campaign: 13 checkpoints, injected
failures, K1–K9 pass. Evidence identity specified, not created. Worst case USD 0.245 [E] within the
proposed USD 0.50 envelope (not authorized). Kit 1.0.0 and adapter 1.0.1 unchanged. G-14 not
authorized; earlier costs pending. No cloud call, resource or cost.

**Update 2026-12-13 (A-19.1).** PR #7 (EEF-17 option A) squash-merged as `94ffa0b` and accepted:
review on the integrated tree, ci and manual `images` green on `main`, 682 tests (676 passed, 5
skipped in CI mode, 1 expected failure EEF-18), kit 1.0.0 intact, K1–K9 pass. The current tree
is remediated; history, tags, release source archives and the PR diff still hold the values.
EEF-20 (sanitization rule for new evidence) is a mandatory requirement before S-02B, planned
with EEF-19. G-14 not authorized; earlier costs pending.

**Update 2026-12-13 (A-19).** EEF-17 option A implemented on branch `eef-17-sanitization` (one
PR to `main`, not merged): five preserved evidence files redacted in the current tree with typed
placeholders and `SANITIZATION.json` records; retrospective outputs regenerated; adapter
`eef.providers.gcp` 1.0.1; no measured value changed (doc 37 §4). History, tags and releases
unchanged. Kit 1.0.0 unchanged. No cloud call, resource or cost.

**Update 2026-12-13 (A-18).** PR #6 (A-17) approved for squash merge; the merge commit SHA is
on `main` and in the owner's records. EEF-17 decided: option A (current-tree sanitization with
provenance, no history rewrite), not yet implemented. G-14 (authenticated S-02B) and the
USD 0.50 envelope stay pending. Kit 1.0.0 unchanged. No cloud call, resource or cost.

**Update 2026-12-13 (A-17).** S-02B and PG-WAL-01 prepared **offline** on `s02b-wal-offline`
(one PR, not merged): C03/C12/C13 decision code and error classifier, WAL guard (observe/simulate
only), `pdr.cec/1.0` builder with a simulated fixture (K1–K9 pass), authenticated collection
matrix (proposal), estimate (worst case USD 0.24 [E] within the proposed 0.50 envelope), runbook
(doc 36), EEF-17 proposal and EEF-18 regression case (doc 37). Local PostgreSQL 16 drill [L] only.
Kit 1.0.0 unchanged. No cloud call, resource or cost. S-02B stays not authorized (G-14).

**Update 2026-12-13 (A-16.1).** PR #4 (A-15) integrated as `622cbbc` (squash, tree identical
to the approved head). ADR 0015 **Accepted**. `protect-main` requires `python`, `terraform`,
`checkov` and `images`. Kit 1.0.0 unchanged (`70718580dc69…`); its publication as `eef-kit-v1.0.0`
follows this documentation change, with v0.4.0 kept as the application's Latest release.
Multicloud adoption: AWS EEF in progress independently (reconciliation in doc 35 §7); Azure
after GCP or AWS completes. Incidents INC-2026-12-13-01/-02 assessed as low sensitivity (doc 31).
No cloud call, resource or cost.

**Update 2026-12-13 (A-15).** PR #3 (EEF, A-14) squash-merged by the owner as `3db0f9a`. A-15
review and stabilization delivered offline on `eef-offline` in one new PR (not merged):
neutral shared parts, minimal AWS/Azure synthetic fixtures, shared version governance and
conformance K9, kit 1.0.0 rebuilt (`70718580dc69…`, unpublished), sanitizer hardening with
fail-safe publication, cleanup-protection tests, retrospective traceability tests, images change
detection hardened, two metadata-exposure incidents registered (doc 31). No cloud call, resource
or cost. ADR 0015 stays proposed until the owner decides.

**Update 2026-12-13 (A-14).** v0.4.0 released: squash merge of PR #2 as `024d9ee` on `main`,
tag `v0.4.0`, release https://github.com/matheusjo83/payer-data-readiness-gcp/releases/tag/v0.4.0
(2026-12-13T00:39:27Z). Experimental Evidence Framework implemented **offline** on branch
`eef-offline` (ADR 0015 proposed, doc 34): Common Evidence Contract `pdr.cec/1.0`, provider-neutral
core, GCP reference provider (17 offline collectors), retrospective reports for G-08, S-01 and
S-02, conformance suite and transfer kit 1.0.0 for later AWS/Azure adoption. No GCP call, API,
resource or cost in A-14. Costs of G-08, S-01 and S-02 stay **pending** (reading not before
2026-12-15T23:13Z and after the December close). S-02B, PG-WAL-01, S-03, bootstrap, WIF, C1 and
HAPI deployment stay blocked. The paragraphs below are the earlier status, kept as history.

Status: updated 2026-12-11T23:30Z. **v0.3.0 published (main `8f7a94e`, tag, release). v0.4.0
offline in progress on branch `v0.4.0-offline` (pushed, no PR): 0.4-01..0.4-04 done offline
(A-10); incidents in doc 31; reviews in doc 32.** **Two authenticated activities so far, both in temporary projects now
deleted:** the G-08 lease spike (A-08, doc 24 §10) and the authenticated S-01 (A-09, doc 28). No
other GCP resource exists or existed. **GCP spend: pending reconciliation for both** (estimates
in the cents; authorized exposure USD 2.17, not spent). No claim of real cloud validation beyond
the spikes' scope.

- Decisions recorded (docs/05-approvals.md §3): baseline v3.10.0 `659ffa0` (Q-01); region
  us-central1 (Q-02); **no organization** (Q-03); serverless hybrid architecture, conditional on
  spikes (Q-04); reuse of cloud-neutral AWS code with provenance (Q-05); USD 50 cumulative budget
  with six lines (Q-07); C1 target 3.00 + emergency 2.00 (Q-08); two projects (Q-10).
- v0.2.0 delivered offline (doc 04, evidence in docs/evidence/v0.2.0): Terraform roots and modules
  with mock-provider tests and mutations; IAM policy model and checker; WIF condition generator
  and evaluator; lease on GCS preconditions; cleanup plan/execute/verify; watchdog dry-run;
  sanitizer; FinOps revision and spend ledger; offline CI and inactive workflow templates.
- Decisions Q-01…Q-18 resolved (docs/05-approvals.md §3). Review findings: doc 23 (lease
  deletion, fail-closed fix, ADR 0013 proposed), doc 11 (cleanup ownership rules, watchdog
  batches), doc 06 (shutdown timing; the 6 h cap does not cover combined C1 failures, 5 h
  recommended for C1).
- Mandatory spikes S-01..S-03: doc 19 (offline parts in v0.3.0; GCP parts need gates).
- v0.3.0 offline (doc 04): done 0.3-01, 0.3-03, 0.3-07, 0.3-08…0.3-12; partial 0.3-02 (bearer
  probe), 0.3-04 (slot drill extended), 0.3-05 (failure-check classification); pending 0.3-06.
  Fourth-brief work: genesis marker, fencing token, bounded watchdog deferral, Workflows
  reconciliation without automatic re-run, controller, C1 local benchmark (≈ 13 min locally).
- Fifth brief (A-08): G-08 spike run (35 case results; ADR 0013 recommendation: Firestore with
  controls, for the owner's decision); genesis race fixed; 1 h deferral priced (4h30 triple fault
  5.25 > 5.00); only a cleanup lease defers the cap; `pdr-step` cut-off (exit 5) and step claims
  (exit 4); 0.3-06 partial offline (7 images, SBOMs, scans); S-01 token-expiry evaluation.
- Sixth brief (A-09): ADR 0013 accepted as direction, hybrid lease implemented offline (doc 26);
  0.3-06 done offline (doc 27: runtime image without Synthea, generator isolated, policy and gate,
  images CI); authenticated S-01 run (doc 28: exact expiry acceptance +20–26 s, orphan multipart
  uploads after failed statements, DuckLake orphan deletion fails on GCS, DuckDB HTTP log leaks
  the bearer token); 4h30 review (doc 06); S-02 plan, S-03 A vs B, audited claim abandonment
  (doc 29).
- Previously open for the owner (A-08): ADR 0013 decision (doc 24 §10, ADR 0013), C1 4h30 candidate (doc 06), SD-02
  (doc 25), G-08 cost reconciliation, any further GCP authorization (none in force).
