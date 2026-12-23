# 73. Probe on the new base: recipe, signature, triage and first run window

Status: **prepared; it takes effect only with the owner's merge**. Authorized by the owner on 2026-12-23 (doc 05, "Probe
recipe and triage"), from `main` `cab065e`. Only public metadata was read: no image layer was downloaded, and nothing was
built, scanned or run. Policy 1.5.0, anchor sequence 6, verifier 1.10.0, gates and workflows are unchanged.

## 1. Result

- The recipe is the one policy 1.5.0 authorizes, byte for byte (SHA-256 `6af6e1df…`).
- The base is still available, and its signature and provenance were verified cryptographically.
- Known findings for `linux/amd64`: 12 CVEs: 9 from the supplier's advisories and 3 from NVD. **None is Critical or reported as exploited** in the records read.
- Seven need triage and have it, one by one: 4 High and 3 of unknown severity. The other 5 are Medium.
- **Whether the gate passes is [H] until a scan.** This base has never been scanned here.

## 2. Availability, 2026-12-23 14:11Z [M]

| Item | Result |
|---|---|
| Index `sha256:e4f5806c…` | served; hash recomputed |
| Manifest `linux/amd64` `sha256:4bdbf006…` | served; hash recomputed; it is the one the index names |
| Configuration and 11 layers | present with the expected sizes (header requests only); an invented digest answers 404 |
| Tag `latest` | still the same index |

## 3. Signature and provenance [M]

`tools/security/verify_image_signature.py` verifies, offline, the documents kept in
[docs/evidence/probe-b2-base](evidence/probe-b2-base/README.md):

- **Trust:** Sigstore's TUF root versions 1 to 16, each signed by the previous one, then the trusted root. The first root is
  trusted as downloaded (its SHA-256 is pinned in the tool); the trusted root equals the copy in Sigstore's GitHub repository.
- **For the index and for the manifest:** one signature, and the attestations of provenance (SLSA v1 format), image
  configuration and SBOM. Each has a valid certificate chain, certificate transparency and transparency-log entry.
- **Signer:** the workflow `release.yaml` of `chainguard-images/images`, branch `main`, on a GitHub-hosted runner.
- **Dates:** attested on 2026-12-22 at 22:02Z, signed on 2026-12-23 at 11:20Z.

Altered documents, another signer, another digest and an expired root are refused (tested). This proves who published the
digest, not that the image has no flaw. The supplier's SLSA level is not claimed. The tool needs `cryptography`, which CI
does not install, so there its cryptographic tests are skipped.

## 4. Known findings

**How they were found.** The 35 packages come from the signed provenance. For each, the supplier's advisories were read
through OSV. The scanner's source (0.122.1) shows that it also searches the origin package and, where the supplier says
nothing, NVD; both were checked. That added a second advisory of each expat High and three findings: one High and one
Medium in glibc, one Medium in util-linux. A first NVD query by version had missed the glibc ones, because NVD leaves out
ranges without an end; the final one read the full list of 17 products and compared the versions locally. Under the names
used, NVD has no record of ncurses or gdbm, so for those two only the supplier speaks.

| CVE | Package | Severity used | Why | In the triage |
|---|---|---|---|---|
| CVE-2026-137992 | `libexpat1` | High | CPU exhaustion by repeated attribute declarations | High, 2 advisories |
| CVE-2026-141595 | `libexpat1` | High | CPU exhaustion by default attributes | High, 2 advisories |
| CVE-2026-141596 | `libexpat1` | High | crash when a handler suspends the parser. The CVE record has High (CVSS 4.0) and Medium (3.1) | High, 2 advisories |
| CVE-2026-5435 | `glibc-2.44` and 2 more | High | overflow in deprecated functions that print DNS records | High, 3 packages |
| CVE-2026-154165 | `libexpat1` | High, from Unknown | heap write through a hostile external DTD | individual evaluation |
| CVE-2026-125709 | `libstdc++` | Medium, from Unknown | buffer overflow after repeated write failures | individual evaluation |
| CVE-2026-115456 | `libstdc++` | Low, from Unknown | out-of-bounds read in `std::from_chars` | individual evaluation |
| CVE-2026-137951 | `libexpat1` | Medium | out-of-bounds read in a special build | not needed |
| CVE-2026-139881 | `libexpat1` | Medium | weak hash salt. The CVE record also has Low | not needed |
| CVE-2026-152923 | `sqlite-libs` | Medium | use after free in FTS5 | not needed |
| CVE-2026-6238 | `glibc-2.44` | Medium | the same deprecated glibc functions, another flaw | not needed |
| CVE-2026-3184 | `libuuid` | Medium | flaw of the `login` program of util-linux | not needed |

The CVE Program and NVD records of all twelve were read on 2026-12-23. Only the six of the Unknown findings are committed,
as SG1 requires.

**Common ground of the seven evaluations.** The supplier lists no fixed package (for CVE-2026-5435 it says nothing). The
probe does not reach the code: it imports `json`, `os`, `socket` and `sys` only, reads no input and has no network. A test runs the probe and checks
that no XML module is loaded. The individual reasons are in `security/candidates/probe-b2.triage.json`, which replaces the
triage of the previous base (doc 69).

**Not expected as findings:** CVE-2019-1010022 (glibc, 9.8 in NVD, disputed) and five other old or disputed entries. The
supplier states that these packages are not affected, and the scanner gives that priority. If one appeared as Critical,
SG1 would block and the campaign would stop.

## 5. What can still block

- **A new advisory.** Any new High, Unknown, Critical or exploited finding blocks, by design.
- **A score for CVE-2026-154165.** If the supplier publishes one, the finding becomes High, and an evaluation of an Unknown
  does not count as a High triage. It would need a short PR. The same key cannot hold both.
- **Expiry of the records:** the oldest is of 2026-12-23T14:16:37Z, so they serve until **2026-12-30T14:16:37Z**, including
  the rebuild after the second approval (doc 72 §4).
- The scanner may name findings differently from what the sources suggest [H].

## 6. First viable run window

A window needs its own PR: a policy that enables approvals with the four scanner grants, and anchor sequence 7. It ends at
most 24 h after the vulnerability database was built. A job may take up to 4 h, so the last one should start 4 h before.

| Window | Database | From | Last start | End |
|---|---|---|---|---|
| **A, first viable** | the committed snapshot, built 2026-12-23T06:20:21Z | today, once both PRs are merged; about 15:00Z if reviewed without delay [E] | 2026-12-24T02:20Z | 2026-12-24T06:20Z |
| **B, reserve** | a new snapshot of 2026-12-24, if built at the usual time [H] | 2026-12-24, about 12:00Z [E] | 2026-12-25T02:20Z [E] | 2026-12-25T06:20Z [E] |

- **Recommendation: A.** The records are fresh, the locator needs no change, and each passing day can bring a new
  advisory. The longest run so far took about 8 minutes [M]; the rest is the owner's review and approvals.
- **Margin:** after A, the records still allow one window a day until the snapshot of 2026-12-29, whose window ends on
  2026-12-30 at about 06:20Z [E]. That covers a failed run, a fix and a repetition. After that, collect again.
- No waiting period is imposed. A failure is not retried automatically, and every run needs its own authorization.

## 7. R1

**Blocked and unchanged.** Its specification has no triage file, and nothing here is reused for it.

## 8. Tests

`tests/test_probe_high_triage.py` (rewritten, 13): exact list, one reason per CVE, versions against the signed SBOM, no
Critical or exploited record, 7-day limit, the expected findings pass SG1, and any other finding refuses.
`tests/test_image_signature.py` (5). Tests bound to the previous recipe now keep it as a fixture. 22 deliberate defects were
inserted in the recipe, the triage, the probe and the signature tool: 19 were caught at first, and all 22 after three
checks of the signature tool got their own tests [M].

## 9. Next, each with its own authorization

1. Merge of this PR.
2. The window PR (section 6).
3. Dispatch for V1 and V2, with both environment approvals by the owner.
