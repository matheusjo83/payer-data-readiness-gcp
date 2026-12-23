# ADR 0020: Evidence for a vulnerability matched only by version (rule B)

Status: **Draft, not in force** (2026-12-23). The owner authorized only this draft (D5, doc 05). Nothing implements it. Until it is accepted, implemented and
anchored, **rule A applies: every match of a Critical or exploited vulnerability blocks**. Policy 1.5.4 is unchanged.

## Context

A scanner compares names and versions. That fails in two ways for libraries copied inside another program:

- it reports flaws in files that were never copied, or already corrected by the program's authors without changing the version text;
- it misses flaws when the copy is not listed.

Doc 82 completes the list, so the first problem appears: 11 Critical matches in DuckDB 1.5.6, some of them in code that is not there. The gate cannot tell
them apart today. The danger of any rule here is that it becomes a way to accept a real flaw. This draft exists to prevent that.

## Decision proposed

Every match belongs to exactly one of four cases. **When in doubt, it is case 4.**

| Case | Meaning | Required proof | Effect |
|---|---|---|---|
| **1. Proven false positive** | the match is **wrong about what the component is**: another product, or a version outside the affected range | the component's identity by commit and hashes, and the official record that excludes it | the match may stop blocking |
| **2. Vulnerable code absent** | the component is the right one, but **the vulnerable file was not compiled or included** | the official source naming the affected file; the build's own record of files, without it; no copy under another name, by content | the match may stop blocking |
| **3. Proven correction** | the vulnerable file is there, **already corrected** | the file's hash equals the one in a **version published by the project that maintains the copy**, and that version declares the correction of this CVE | the match may stop blocking |
| **4. Vulnerability present** | the defective code is there, or its absence or correction was not proven | — | **blocks**. Going ahead would be **risk acceptance**, which this rule does not offer |

**Risk acceptance is not evidence.** Cases 1 to 3 say "the flaw is not here". Risk acceptance says "it is here and we go on". For Critical or exploited
vulnerabilities effectively present there is **no exception, by anyone**. For High, the present triage stays as it is, and this ADR does not widen it.

## Limits of the rule

- **Never accepted as proof:** "we do not call it"; "the data is synthetic"; "there is no network"; a compiler option without the build record; a statement by the
  supplier without a hash; `relevant: false`; absence from another scanner.
- **Exploited vulnerabilities (KEV): only case 3.** Cases 1 and 2 stay blocked for them, even if they seem evident.
- **One record per vulnerability and component.** No groups, no patterns, no "all of this library".
- **Tied to:** CVE, component, DuckDB commit, file hashes, artifact hash and date of the official record. Any difference cancels it.
- **Expiry:** 7 days, as in the present official records. A change in the official record cancels it at once.
- **Who decides:** automation collects the proof; **the owner approves each record**, in a reviewed pull request. The gate then checks it again; approval alone is not enough.
- **Header files count as included.** If a file is there and only part of it is used, the case is 4.
- The original match is always shown in the result, with its case, never removed from it.

## Examples (not decisions)

| Match | Case today | Why |
|---|---|---|
| Brotli CVE-2026-111497 in DuckDB 1.5.6 | **4** | the defective file is there and is used |
| The same, in DuckDB 2.0.1 | candidate to 3 | the file changed in the version that declares the correction |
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

1. Acceptance of this text by the owner.
2. Build record of files (doc 82 §5), tested with a file hidden, renamed and copied into another.
3. A separate pull request with verifier, policy and anchor, and tests: each case; each false proof above refused; an exploited vulnerability in cases 1 and 2 refused; expired,
   altered, reused and grouped records refused; no path for risk acceptance.
4. An independent review of the diff before the merge.

## Consequences

- Positive: a corrected DuckDB can pass, with proof that can be repeated.
- Negative: **the rule "Critical blocks, always" becomes "Critical blocks unless proven absent or corrected"**. It is a real change of the gate, with more code and
  more ways to fail. If the build record were wrong, a real flaw could pass; that is why item 2 comes first.
- Provider-neutral: nothing in it is specific to GCP.

## Open questions for the owner

1. Should case 1 be available for exploited vulnerabilities when the product is plainly another? The draft says no.
2. Is the hash of a file in a version published by DuckDB enough for case 3, or must the original library's correction also be compared by a person? The draft asks only for the first.
