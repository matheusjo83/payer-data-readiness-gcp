# ADR 0020: Evidence for a vulnerability matched only by version (rule B)

Status: **Accepted in concept by the owner, not in force** (D9, 2026-12-23, doc 05). It has **no operational effect** and nothing implements it. **Rule A applies: every match
of a Critical or exploited vulnerability blocks**, until implementation, adversarial tests, independent review and a specific authorization. Policy 1.5.4 is unchanged.

**Update 2026-12-30: implementation suspended by the owner** (doc 05; [doc 104](../104-resumption-analysis.md) §6). Rule A is unchanged. The text below is kept as the record of the concept, is not withdrawn, and must not be implemented without a new decision.

## Context

A scanner compares names and versions. That fails in two ways for libraries copied inside another program:

- it reports flaws in files that were never copied, or already corrected by the program's authors without changing the version text;
- it misses flaws when the copy is not listed.

Doc 82 completes the list, so the first problem appears: up to 11 Critical matches in DuckDB 1.5.6, some of them in code that is not there. The gate cannot tell
them apart today. The danger of any rule here is that it becomes a way to accept a real flaw. This text exists to prevent that.

## Decision

Every match belongs to exactly one of four cases. **When in doubt, it is case 4.**

| Case | Meaning | Required proof | Effect |
|---|---|---|---|
| **1. Proven false positive** | the match is **wrong about what the component is**: another product, or a version outside the affected range | the component's identity by commit and hashes, and the official record that excludes it | the match may stop blocking |
| **2. Vulnerable code absent** | the component is the right one, but **the vulnerable file was not compiled or included** | the official source naming the affected file; the build's own record of files, without it; no copy under another name, by content | the match may stop blocking |
| **3. Proven correction** | the vulnerable file is there, **already corrected** | the file's hash equals the one in a **version published by the project that maintains the copy**, and that version declares the correction of this CVE; **for Critical and exploited vulnerabilities, also the comparison by a person** (below) | the match may stop blocking |
| **4. Vulnerability present** | the defective code is there, or its absence or correction was not proven | — | **blocks**. Going ahead would be **risk acceptance**, which this rule does not offer |

**Risk acceptance is not evidence.** Cases 1 to 3 say "the flaw is not here". Risk acceptance says "it is here and we go on". For Critical or exploited
vulnerabilities effectively present there is **no exception, by anyone**. For High, the present triage stays as it is, and this ADR does not widen it.

## Case 3 for Critical and exploited vulnerabilities: comparison by a person

The maintainer of a copy may adapt the correction instead of copying it. DuckDB did so with Brotli. An equal hash then proves which file is there, not that the adaptation is
right. So a person with technical knowledge of the code compares it with the **official correction of the original library**, and records:

- the official correction: project, commit and the versions that contain it;
- the files compared, with their hashes: before and after, in the original library and in the copy;
- for **each part** of the official correction, where it is in the copy, or why it does not apply;
- every difference, with its effect on the flaw;
- the conclusion, the person's name and the date.

Automation may prepare the material, but its analysis **does not count as the comparison**. A part without a match, or a doubt, means case 4. The comparison is added to the hashes
and evidence of the table; it replaces none of them.

## Link to the artifact really built

Proof about source code is not enough: the corrected file could be in the source and not in the program. **For cases 1 to 3, an unbroken chain is required:**

| Link | What it shows |
|---|---|
| 1. Verified source | the file's hash, inside an input accepted by SG0 |
| 2. Build record | that this file, with this hash, was the one compiled or included; and that no other copy of the same library was used |
| 3. Result of the build | that the compiled module with this hash came from that build (SG2) |
| 4. Final image | that the module in the evaluated image, by digest, has the same hash (SG3) |

- The gate checks every link again. A missing or different link means **case 4**.
- The build record is produced by the build, which runs third-party code. It is therefore checked against the verified source and the resulting module, and not trusted alone. How
  to do this must be shown in the design, before any code.
- **Consequence:** a program received already compiled, without this chain, cannot use the rule. The official DuckDB, PyArrow or HAPI packages stay under rule A.

## Limits of the rule

- **Never accepted as proof:** "we do not call it"; "the data is synthetic"; "there is no network"; a compiler option without the build record; a statement by the
  supplier without a hash; `relevant: false`; absence from another scanner.
- **Exploited vulnerabilities (KEV): only case 3.** Cases 1 and 2 stay blocked for them, even if they seem evident.
- **One record per vulnerability and component.** No groups, no patterns, no "all of this library".
- **Tied to:** CVE, component, component's source commit, file hashes, artifact hash, image digest and date of the official record. Any difference cancels it.
- **Expiry:** 7 days, as in the present official records. A change in the official record cancels it at once.
- **Who decides:** automation collects the proof; **the owner approves each record**, in a reviewed pull request. The gate then checks it again; approval alone is not enough.
- **Header files count as included.** If a file is there and only part of it is used, the case is 4.
- The original match is always shown in the result, with its case, never removed from it.

## Examples (not decisions)

| Match | Case today | Why |
|---|---|---|
| Brotli CVE-2026-111497 in DuckDB 1.5.6 | **4** | the defective file is there and is used |
| The same, in DuckDB 2.0.1 built by the gate | candidate to 3 | the file changed in the version that has the correction; the comparison by a person and the link to the artifact are missing |
| Mbed TLS, four Critical (TLS sessions, Diffie-Hellman) | candidate to 2 | those source files are not in the copy; the build record is missing |
| Thrift, flaws of the C library | candidate to 2 | that library is not in the copy; the version is not established either |
| httplib, flaw of the server part | **4** | the server is in the same header file |
| ICU CVE-2020-10531 (High) | present triage | not Critical; the correction was seen in the file, without comparison with an official one |

## Alternatives

| Alternative | Assessment |
|---|---|
| Rule A, no change | safest and simplest; no version of DuckDB studied passes, not even a corrected one (doc 83 §4) |
| Remove the embedded libraries from the list | rejected: it hides them |
| Change the version text in our inventory | rejected: it would be a false statement |
| Ask DuckDB to update the version text of its copies | useful and complementary; not under our control |
| General exceptions with a justification | rejected by the owner |

## Before it could take effect

The concept is accepted. **All four conditions are still missing:**

1. **Implementation**, in a separate pull request with verifier, policy and anchor, including the build record of files (doc 82 §5) and the chain above.
2. **Adversarial tests:** each case; each false proof above refused; an exploited vulnerability in cases 1 and 2 refused; expired, altered, reused and grouped records refused; a
   file hidden, renamed or copied into another; each link of the chain broken; case 3 without the comparison, or with a part missing, refused; no path for risk acceptance.
3. **Independent review** of the diff before the merge, by someone who did not write it.
4. **Specific authorization** of the owner to put it in force.

## Consequences

- Positive: a corrected DuckDB can pass, with proof that can be repeated.
- Negative: **the rule "Critical blocks, always" becomes "Critical blocks unless proven absent or corrected"**. It is a real change of the gate, with more code and
  more ways to fail. If the build record were wrong, a real flaw could pass; that is why the chain to the artifact is required.
- Negative: each corrected Critical or exploited vulnerability needs work by a person, repeated when a file or commit changes.
- Provider-neutral: nothing in it is specific to GCP.

## Questions answered by the owner (D9, 2026-12-23)

1. Should case 1 be available for exploited vulnerabilities when the product is plainly another? **No.** They stay blocked in cases 1 and 2.
2. Is the hash of a file in a published version enough for case 3? **No, for Critical and exploited vulnerabilities:** a person must also compare it with the original library's
   official correction, besides the hashes and evidence. The proof must link the corrected code to the artifact really built.
