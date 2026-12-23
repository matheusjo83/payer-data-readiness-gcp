# 69. Triage of the High findings of the probe base

Status: **offline analysis, awaiting the owner's review**. Authorized by the owner on 2026-12-23 (doc 05, "Probe base
triage"), from `main` `4e63910`. No merge, dispatch, rerun, pull, build or scan by the agent. Policy, anchor, grants,
verifier bundle and workflows are unchanged. This is analysis, **not a risk acceptance**.

## 1. Result

Base: `python:3.12-slim@sha256:5b5fe805…`. Historical scan: Grype 0.122.1, database of 2026-12-11.

| Group | CVEs | Occurrences | In the triage file |
|---|---|---|---|
| No fix in Debian stable, assessed one by one (§3) | 17 | 58 | yes |
| Fix published by Debian: **remediation** (§4) | 11 | 31 | **no**: they keep blocking |
| Total reconciled | 28 | 89 | |
| Published or rescored after the scan (§5) | at least 7 | unknown | **no**: they keep blocking |

**The probe still cannot pass SG1 with this base**, and two of the new findings are probably Critical, which the policy
never lets a triage release (§5).

## 2. Method

- **Sources, read on 2026-12-23:** Debian security tracker (status and fixed versions), CVE records, NVD scores, util-linux
  advisories, Debian package file lists for trixie. The SBOM of the historical scan gives the installed versions.
- **Classes.** *Code absent*: no installed package carries the vulnerable code. *Not reached*: a package carries it, but
  the probe's run never gets there.
- **How SG1 uses the file.** It only checks that a key exists: an entry saying "needs a fix" would also release the
  finding. So findings that need remediation or a decision are left out of the file.
- **Keys** are `CVE|package`, never a CVE alone. SG1 does not compare versions, so tests bind the file to the base digest
  and the installed versions. A new base makes them fail and forces a new assessment.
- **Run conditions used below:** the gate runs the probe with network none, a read-only root, all capabilities dropped, no-new-privileges and user 10001. The probe imports only `json`, `os`, `socket` and `sys`.
- **Limits.** The probe's loaded modules were checked with this repository's Python, not inside the image. File lists are
  those of the current trixie packages. The image's `/etc/fstab` was not read **[H]**; `no-new-privileges` alone already
  stops the setuid path.

## 3. Assessed, no fix in Debian stable (17 CVEs, 58 occurrences)

Debian marks most of them "minor issue". The other packages of each CVE are listed by the scanner because they share the
source package; they do not carry the code. Operational impact of waiting: none for the probe's function, and there is
no Debian stable update to apply today.

| CVE | Occ. | Code is in | Justification | Fix | R1 |
|---|---|---|---|---|---|
| [CVE-2025-69720](https://security-tracker.debian.org/tracker/CVE-2025-69720) | 4 | `ncurses-bin` | Stack overflow in the infocmp command (progs/infocmp.c). Only ncurses-bin ships infocmp; the other ncurses packages carry no such code. The probe starts no terminal tool and imports neither curses nor readline. | fixed upstream in 6.5-20251213 and in Debian sid | reassess |
| [CVE-2026-102010](https://security-tracker.debian.org/tracker/CVE-2026-102010) | 3 | none installed | The defect is in the __gnu_pbds::priority_queue template (binary_heap_tag, erase_if). It is header code of the compiler development package, which is not installed; the runtime packages do not carry it. | fixed in Debian sid (14.4.0-3) | package only: DuckDB itself could have compiled the template and must be checked in its own source |
| [CVE-2026-119373](https://security-tracker.debian.org/tracker/CVE-2026-119373) | 1 | `libsqlite3-0` | Overflow in FTS5 when merging detail=none prefix lists, reached by a prefix MATCH query on such a table. The probe does not import sqlite3, so the library is not loaded and no SQL runs. | fixed upstream in 3.54.0 and in Debian sid | reassess |
| [CVE-2026-119374](https://security-tracker.debian.org/tracker/CVE-2026-119374) | 1 | `libsqlite3-0` | Overflow in fts5DoSecureDelete, reached by deleting from a corrupted FTS5 index with secure-delete on. The probe opens no database file and does not load the library. | fixed upstream in 3.54.0 and in Debian sid | reassess |
| [CVE-2026-119379](https://security-tracker.debian.org/tracker/CVE-2026-119379) | 1 | `libsqlite3-0` | Overflow in sqlite3changeset_apply of the session extension, reached by applying a crafted changeset. Python 3.12 sqlite3 offers no changeset call, and the probe does not import it. | fixed upstream in 3.54.0 and in Debian sid | reassess |
| [CVE-2026-146837](https://security-tracker.debian.org/tracker/CVE-2026-146837) | 2 | `libc6` | catopen accepts a path in LANG. An attacker must control the environment of a program that calls catopen. The gate passes no environment to the container and the probe opens no message catalog. libc-bin ships tools, not the function. | no Debian fix, sid included | reassess |
| [CVE-2026-146838](https://security-tracker.debian.org/tracker/CVE-2026-146838) | 2 | `libc6` | wcrtomb/wcsrtombs overflow with the CP1255 character set, used only by the yi_US locale. The locales package is not installed and libc-bin ships only C.utf8, so no process can select that locale. | fixed in Debian sid (2.43-10) | same locale argument if R1 still has no locales package; confirm |
| [CVE-2026-148636](https://security-tracker.debian.org/tracker/CVE-2026-148636) | 1 | none installed | Quadratic time in CPAN::Meta::YAML. The perl-base file list has no CPAN/Meta/YAML.pm and no other Perl package is installed. | no Debian fix, sid included | package argument holds for the same perl-base version |
| [CVE-2026-54369](https://security-tracker.debian.org/tracker/CVE-2026-54369) | 1 | `libacl1` | Symlink traversal in the libacl path functions, harmful when a privileged process handles a path an attacker controls. The probe runs as one unprivileged user, calls no ACL function, and there is no second user in the container. | fixed upstream in 2.4.0 and in Debian sid; Debian plans a point release | reassess: R1 runs file tools as root during its build |
| [CVE-2026-54370](https://security-tracker.debian.org/tracker/CVE-2026-54370) | 1 | none installed | Race in the getfacl, setfacl and chacl commands. They belong to the acl package, which is not installed; libacl1 ships only the library. | fixed upstream in 2.4.0 and in Debian sid | package argument holds while the acl package is absent |
| [CVE-2026-76642](https://security-tracker.debian.org/tracker/CVE-2026-76642) | 9 | `libmount1`, `mount` | Post-mount hooks (X-mount.idmap, X-mount.owner) run after a failed mount helper. It needs setuid mount and a prepared fstab entry. Setuid mount cannot gain privilege under no-new-privileges, and the container has no user entry in /etc/fstab. | fixed upstream in 2.41.6 and in Debian sid | reassess |
| [CVE-2026-78408](https://security-tracker.debian.org/tracker/CVE-2026-78408) | 9 | `util-linux` | nsenter --join-cgroup leaks a cgroup descriptor opened by root. A privileged operator must run nsenter against a hostile target; nobody runs it in the container and the probe is not root. Only util-linux ships nsenter. | fixed upstream in 2.41.6 and in Debian sid | reassess |
| [CVE-2026-78409](https://security-tracker.debian.org/tracker/CVE-2026-78409) | 9 | `libmount1`, `mount` | X-mount.subdir can follow a link outside the mounted filesystem. The upstream advisory lists 2.42 and later, and 2.41.5 is installed; Debian still lists trixie as open, so the code is treated as present. Setuid mount cannot gain privilege under no-new-privileges, and the container has no user entry in /etc/fstab. | fixed upstream and in Debian sid | reassess |
| [CVE-2026-78410](https://security-tracker.debian.org/tracker/CVE-2026-78410) | 9 | `libmount1`, `mount` | The source of a user bind mount can be swapped before setuid mount uses it. It needs an fstab bind entry open to users. Setuid mount cannot gain privilege under no-new-privileges, and the container has no user entry in /etc/fstab. | fixed upstream in 2.41.6 and in Debian sid | reassess |
| [CVE-2026-82560](https://security-tracker.debian.org/tracker/CVE-2026-82560) | 1 | none installed | Endless loop in Pod::Text. The perl-base file list has no Pod/Text.pm and no other Perl package is installed. | no Debian fix, sid included | package argument holds for the same perl-base version |
| [CVE-2026-9538](https://security-tracker.debian.org/tracker/CVE-2026-9538) | 1 | none installed | Memory exhaustion in Archive::Tar. The perl-base file list has no Archive/Tar.pm and no other Perl package is installed. | fixed in Debian sid (5.42.3-1); Debian postponed the trixie update | package argument holds for the same perl-base version |
| [CVE-2026-95619](https://security-tracker.debian.org/tracker/CVE-2026-95619) | 3 | `libstdc++6` | Integer overflow in the aligned operator new of libstdc++. The code is in libstdc++.so.6 only. The probe is a Python script with no C++ extension, so the library is not loaded. | fixed in Debian sid (14.4.0-3) | NOT reusable: DuckDB is C++ and loads this library |

## 4. Requires remediation (11 CVEs, 31 occurrences)

Debian published these fixes in trixie-security. The remedy is a base with the updated packages, not a triage entry.

| CVE | Occ. | Fixed in | Defect | Note for the probe (not a release) |
|---|---|---|---|---|
| [CVE-2026-107493](https://security-tracker.debian.org/tracker/CVE-2026-107493) | 3 | `3.5.10-1~deb13u1` | use after free when an application reuses its own stack after a failed PEM read | the probe loads no OpenSSL library |
| [CVE-2026-107494](https://security-tracker.debian.org/tracker/CVE-2026-107494) | 3 | `3.5.10-1~deb13u1` | memory exhaustion by a QUIC peer | the probe loads no OpenSSL library |
| [CVE-2026-107496](https://security-tracker.debian.org/tracker/CVE-2026-107496) | 3 | `3.5.10-1~deb13u1` | endless loop encrypting CMS to a hostile EC certificate | the probe loads no OpenSSL library |
| [CVE-2026-121482](https://security-tracker.debian.org/tracker/CVE-2026-121482) | 3 | `3.5.10-1~deb13u1` | CPU exhaustion verifying CMS/PKCS#7 with CRL checking on | the probe loads no OpenSSL library |
| [CVE-2026-124709](https://security-tracker.debian.org/tracker/CVE-2026-124709) | 3 | `3.5.10-1~deb13u1` | memory growth in a QUIC server | the probe loads no OpenSSL library |
| [CVE-2026-84786](https://security-tracker.debian.org/tracker/CVE-2026-84786) | 3 | `3.5.10-1~deb13u1` | client crash with DANE and an unusual TLSA mix | the probe loads no OpenSSL library |
| [CVE-2026-88823](https://security-tracker.debian.org/tracker/CVE-2026-88823) | 3 | `3.5.10-1~deb13u1` | AES-GCM-SIV leaves part of the additional data unauthenticated | the probe loads no OpenSSL library |
| [CVE-2026-95691](https://security-tracker.debian.org/tracker/CVE-2026-95691) | 3 | `3.5.10-1~deb13u1` | use after free in a QUIC client | the probe loads no OpenSSL library |
| [CVE-2026-95692](https://security-tracker.debian.org/tracker/CVE-2026-95692) | 3 | `3.5.10-1~deb13u1` | AES-GCM-SIV accepts a nonce of the wrong length | the probe loads no OpenSSL library |
| [CVE-2026-136270](https://security-tracker.debian.org/tracker/CVE-2026-136270) | 2 | `2.41-12+deb13u6` | OUTPUT_CHARSET reaches setuid programs | the probe is not setuid and nobody else sets its environment |
| [CVE-2026-84243](https://security-tracker.debian.org/tracker/CVE-2026-84243) | 2 | `2.41-12+deb13u6` | LANGUAGE may load a message catalog from any path | the probe is not setuid and nobody else sets its environment |

- The current `python:3.12-slim` for amd64 is `sha256:c0f2c86b…`, pushed on 2026-12-19 (Docker Hub metadata, nothing pulled).
- Debian's current trixie-slim manifest already lists both fixed versions. That the new Python image carries them is **[H]**.
- **Operational impact:** a new digest changes the Dockerfile hash, so it needs a policy version (`pull_authorizations`,
  `build_authorizations`) and an anchor sequence.

## 5. New since the historical scan: needs a human decision

Whether the pinned database (2026-12-23) reports each of them, and with which severity, is **[H]** until a scan.

| CVE | Package | Score | Debian stable | Note |
|---|---|---|---|---|
| **CVE-2026-151128** | perl (`perl-base`) | **9.8** | open | Module::Load code injection. `perl-base` does not ship Module/Load.pm |
| **CVE-2026-151129** | perl (`perl-base`) | **9.1** | open | Module::Load loads files outside its path. Same remark |
| CVE-2026-120664 | openssl | 7.5 | open | slow certificate validation; published 2026-12-22 |
| CVE-2026-150246 | shadow (`passwd`) | 8.8 | fixed in `1:4.17.5-0+deb13u1` | `--prefix` confusion in usermod |
| CVE-2026-154739 | sqlite3 | 8.5 / 7.8 | open | FTS5 overflow |
| CVE-2026-154740 | sqlite3 | 8.5 / 7.8 | open | FTS5 overflow |
| CVE-2026-119586 | sqlite3 | 8.5 / 7.8 | open | command-line shell, not installed; older, rescored on 2026-12-18 |

- **Why Critical is likely:** the 9.8 and 9.1 come from the same source (CISA's enrichment, shown by NVD) whose 7.5 made two
  other perl CVEs High in the historical scan.
- **Consequence:** the policy blocks every Critical, even when the code is absent. Updating `python:3.12-slim` does not help
  either, because Debian stable has no perl fix.
- The list may be incomplete: findings of non-Debian components were not searched.

## 6. Proposal, not implemented

All options need a policy version, an anchor sequence and a new run window, so each needs its own authorization.

| Option | For | Against |
|---|---|---|
| **P1. Probe on a small base without perl (recommended for the probe)** | attacks the cause; V1/V2 test the approval path, not the base | the base must be chosen and its findings assessed first; no longer R1's base |
| P2. Newer `python:3.12-slim` | clears §4 [H]; same family as R1 | probably still blocked by the two perl findings |
| P3. Wait for a Debian fix or a new score | no change | no date; the grants expire |

Changing the gate to release Criticals whose code is absent is **not** proposed.

## 7. Reuse in R1

R1's specification keeps `triage: null`; nothing is reused automatically. R1 has the same base today, so §4 and §5 block it
as well. When R1 is assessed:

- *Code absent* (5 CVEs) can be reused if package and version are identical, with the remark in §3 for CVE-2026-102010.
- *Not reached* (12 CVEs) depends on what runs. R1 runs DuckDB and has root build steps, so each needs its own review.
- CVE-2026-95619 cannot be reused: DuckDB loads `libstdc++`.

## 8. Run window

The grants end at 2026-12-24T06:20:21Z and the last job can start at 02:20:21Z. There is time left, but **no useful run in
this window**: with this base it would stop at SG1. A new base needs a new policy, so a new window is the realistic path.
Until then approvals stay enabled and the grants stay valid; PR D (approvals off, grants removed) can close them earlier.

## 9. Tests

`tests/test_probe_high_triage.py`, 9 tests: the 89 occurrences reconcile; one justification per CVE; no key without a
package; base digest and versions bound; R1 untouched. Through the real pipeline and SG1, the historical scan is still
refused with `high_not_evaluated: 11 unique`; a new High, another package or a Critical is refused too.
