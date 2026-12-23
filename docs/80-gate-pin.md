# 80. GATE-PIN: the anchor covers everything a candidate run loads

Status: **draft PR; it takes effect only with the owner's merge, and needs one change of `candidate.yml` by the owner**. Authorized by the
owner on 2026-12-23 (doc 05, "GATE-PIN"), from `main` `421bfb7`. Verifier 1.11.0, anchor sequence 11. Policy 1.5.4, approvals disabled and
the absence of grants are unchanged. Offline: no dispatch, no GCP operation. **R1 stays blocked.**

## 1. The problem

- The anchor pinned the verifier's files only. Thirteen other modules (doc 77 §3) and the workflow were bound only by the run's commit, a
  comparison made by people.
- The verifier's hash was compared only in SG4, after the downloads and the build.
- The first code to run was `candidate_run.py`, and the code that reads the anchor is `runner_trust.py`. **Both are among the thirteen.** A
  check written only in Python in this repository would have been those modules checking themselves.

## 2. The chain

| Step | Who checks | What | When |
|---|---|---|---|
| 1 | a few lines **in the workflow file**; no repository code | the hash of the verifier's files equals the anchor's `verifier_pin` | first step after the checkout, in both jobs |
| 2 | `producers.py`, part of the verifier, so already checked by step 1; runs alone, with the standard library only | the 13 modules and `candidate.yml` equal the hashes in it; nothing in the repository would be imported in their place | same step |
| 3 | `candidate_run.py`, already checked by step 2 | steps 1 and 2 again, and the history of the anchor (rollback) | before the policy, the approval, any download or build |
| 4 | SG4 | steps 1 and 2 again, reading the files again | before the execution |

- **No loop:** the workflow has no hash in it. It reads the pin from the anchor, the anchor pins `producers.py`, and `producers.py` pins the
  workflow.
- `bundle.txt` lists the verifier's files for step 1. It does not need to be trusted: the hash covers the names as well as the contents.
- The schema of the anchor is unchanged.
- **The cleanup no longer runs if this step refuses.** It is `candidate_run.py` too, and `if: always()` would have run it unverified. At that
  point there is nothing to clean.
- Python can load a file no hash covers in place of a pinned one: a compiled module, committed bytecode, a folder with the module's name, or a
  `json.py` at the root. All are refused (`producer_shadowed`).

| Refusal | Meaning |
|---|---|
| `verifier_divergent` | the verifier, or its manifest of hashes, is not the one the anchor pins |
| `producer_absent`, `producer_divergent` | a pinned file is missing; or altered, or a link |
| `producer_shadowed` | something would be imported in place of a pinned or standard module |

## 3. The workflow change, by the owner

`infra/github/workflow-templates/candidate-v2.yml` has the new version. The owner copies it, byte for byte, over
`.github/workflows/candidate.yml`:

- SHA-256 before: `409858be1cfddfb0f28f90574032134561a93ef3a34958238063a007c23be07b`
- SHA-256 after: `dea20038cf750f4e7178cfb4222685940682934c591b3e859e58c9fdf7e4c8cf`

Until then the gate refuses every run, and CI is red. `check_workflows.py` has a new rule, C10: the step must be exactly this one, right after
the checkout, with nothing at job or workflow level that could act before it. Rule C7 now requires the new condition of the cleanup.

## 4. Changing a pinned file from now on

New hash in `producers.py`, which changes the verifier, which needs a new anchor sequence with the old verifier in `superseded_verifiers`. A test
fails if a run starts loading a file that is not pinned.

## 5. Verification

New `tests/test_gate_pin.py`. The first check is tested by running the step itself, taken from the template, on a copy of the gate.

| Case | Result |
|---|---|
| Each of the 14 files altered, absent, or replaced by a link with the same content | refused, naming the file [M] |
| Each verifier file altered or absent | refused [M] |
| Altered code in any of these | never runs before the refusal [M] |
| Manifest with the hash of an altered module, emptied, or removed from the list | refused [M] |
| Anchor back to sequence 10, or forged without a new sequence | refused, `trust_rollback` [M] |
| The whole gate back to verifier 1.10.0, with a matching anchor | refused: it has no manifest [M] |
| Divergence in the driver, in each job | the pipeline does not start [M] |
| Divergence in SG4, with everything else valid | refused [M] |

- With the new workflow in place, locally: 1,733 tests, 8 skipped, 1 expected failure, no other failure [M].
- Without it: 60 of the 1,733 do not pass, because the gate refuses [M]. This is what CI shows until the owner's change.
- 30 of 30 deliberate defects caught, with the hashes recomputed so that the change of hash alone does not catch them [M]. A first round showed
  one that no test caught (another action in place of the checkout); its test was added.

**Limits**
- The root is the anchor and the workflow in `main`. Someone who gets both changed, with a new sequence, in an approved pull request changes the
  gate. What prevents it is the owner's review and that the bot cannot change workflows.
- GitHub reads the workflow before any check. An altered workflow could skip step 1; steps 3 and 4 still refuse it if the rest is intact.
- The runner's image, its Python and the pinned actions are trusted, as before (doc 56 §2).
- In SG4 the modules are checked only on a runner. The verifier installed outside the clone, not in use, has no such modules beside it.
- Shown offline only. The first authorized run will be the first operational evidence.

## 6. Next

The owner's change of `candidate.yml`, a final evidence commit, the owner's review and merge. R1 stays blocked and needs its own operational
authorization.
