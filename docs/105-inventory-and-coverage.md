# 105. The gate reads the bytes, and asks the scanner to prove it has data

Status: **done**, PR #84 merged as `03df66c` (GATE-INV), authorized by the owner on 2026-12-30 (doc 05). It closes gaps L01 and L02 of [doc 104](104-resumption-analysis.md) in code, offline.
Verifier 1.17.0, anchor sequence 24. The policy (1.5.11), rule A, the workflows, the recipes and the grants (none) do not change. **R1 stays blocked.**

Labels: [M] measured or read; [E] estimate; [H] hypothesis; [P] pending.

## 1. The false negative, before and after

A module with Brotli 1.1.0 inside (CVE-2026-111497, Critical and exploited), an inventory that leaves Brotli out, and scans that report nothing.

| Case | Before | Now |
|---|---|---|
| Brotli not in the inventory | **pass** | refused: `embedded_component_undeclared` |
| Brotli listed, finding returned | refused | refused: `critical_present`, `kev_present` |
| Brotli listed, scanner silent | pass | refused: `coverage_contradicted` or `coverage_not_demonstrated` |
| Brotli listed as a fixed version | pass | refused: `component_version_unproven` |

The first case is also tested through the whole pipeline. With the bytes of the real DuckDB 1.5.6 module, read locally as data, and an inventory that lists only DuckDB,
SG1 refuses and names 16 libraries, Brotli and Mbed TLS among them [M].

## 2. What SG1 requires now

**Inventory against the bytes** (`observe.py`). The final files of the image archive are read as data, also inside zip, tar, gzip, bzip2 and xz. Nothing is executed.

- Every file of machine code must be in the inventory by its hash, or belong to an installed system package **and** still have the content that package recorded.
- Each component must be seen in the bytes, with the version they show and every name the vulnerability sources use for it. Mbed TLS needs two.
- A library seen and not listed is refused. So are renamed or duplicated entries, a CPE of another supplier or version, and an absent or different file.
- **A copy that shows no version is refused.** The only other proof accepted is the one of contract 1.3 (commit and advisory source).
- JAR and JavaScript files have no comparison yet: refused. So is content that cannot be read.
- `relevant: false` no longer exempts anything seen in the bytes.

**Coverage** (`coverage.py`). A third scan, with the same scanner and database, asks about a known affected version of each product in the inventory. If the expected CVE does not come back, or no such question exists for the product, the result is a refusal.
The ten questions come from answers seen in stored scans ([canaries.json](evidence/gate-inventory/canaries.json)). Seven were seen with Grype 0.122.1, which the policy pins; SQLite, libexpat and libxml2 only with 0.124.0. If the pinned version answers differently, the gate refuses.
System packages depend on the conventional scan, which must have recognised the distribution.

**Findings.** When SG1 passes, the log has `sg1-findings:` lines with every finding of the two scans and why it did not block. When it refuses, the log now also has the reasons. Both are sanitized, bounded and `authorizes: false`.
If the list of a pass cannot be made or published, there is no pass.

## 3. Verification

- 35 new tests; 2,099 in all. 38 of 38 deliberate defects caught; four harmless changes, used as controls, were not reported.
- Six local image archives, from 221 to 1,022 MiB, read in 12 to 19 s each with four at a time: 665 to 755 packaged files recognised, none unreadable [M]. This time is added to a candidate run, plus one short scan [P].
- One existing test changed its meaning: a passing SG1 used to print nothing, and now prints its findings. The others changed only in fixtures, counts and versions.

## 4. What this means for R1

**The present recipe of R1 would be refused, and completing its inventory is not enough:**

- Brotli and others show no version in the module. Someone must decide how to prove it from the verified source: a gate change with its own authorization.
- For cpp-httplib, ICU and others no answer of the scanner was recorded. They need a commit and an advisory source, or a recorded answer.
- The official Python image has its own machine code outside the system packages: 169 such files were counted in a local pipeline image [M]. The gate does not know those libraries. A base whose Python is a system package avoids it, as the probe's does.

The probe has no component to list. Its synthetic image passes; the real base was not read again, so its package database is assumed to have the usual format [H].

## 5. Limits

- A library is recognised by short texts. One that is not in the table, or whose texts were removed, **is not found** unless its file is unlisted. Absence of a text does not prove absence of the library.
- Python source, data files, and what a system package copied inside its own files are not compared.
- Ownership rests on the package database inside the image. A recipe could alter it; recipes are authorized by hash.
- An answer shows that the scanner has data for a product, not that every flaw of it is there.
- The list of a pass has the findings of the two scans, not the ones of the supplementary advisory source.
- No real run was made. The behaviour in a candidate run is [P] and needs its own window.

## 6. Effect on CI

One run each, on GitHub's runners [M]:

| | `main` after PR #83 | This PR, first run | Difference |
|---|---:|---:|---:|
| `python` job | 202 s | 225 s | +23 s |
| Unit tests | 185.0 s (2,064) | 207.2 s (2,099) | +22 s |

- The new test file takes under 1 s. In a local comparison by file, the increase is in the tests that repeat the pin check for each pinned file (two more files now) and in those that run the pipeline.
- Part of it is variation between runs: a test file that this change does not touch also differed by 4 s locally. The same step took 178 s in PR #83.
- The `python` job still sets the duration. Splitting it (doc 104 §9) is not in this PR.
