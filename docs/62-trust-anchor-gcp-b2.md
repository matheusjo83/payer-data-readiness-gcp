# 62. Runner trust anchor on `main`, modality `github-environment` (ADR 0019, sequence 1)

Status: **committed, inert**. Authorized by the owner on 2026-12-21 (doc 05, "Trust anchor"). The anchor alone
enables nothing: policy 1.3.0 keeps approvals disabled and has no tool grants, so any candidate run still refuses.
Nothing was built, scanned or run; no workflow was dispatched; no environment, policy or protection was changed.

## 1. Content

`security/trust/gcp.json` (mode 100644; read by `tools/security/gate/runner_trust.py` from the git object of the
run's commit, never from the working tree):

| Field | Value | Why |
|---|---|---|
| `schema` | `pdr.security-gate-runner-trust/1.1` | the schema with a modality |
| `identity`, `version`, `sequence` | `trust-pdr-gcp-runner`, `1.0.0`, `1` | identity is fixed for the anchor's whole history; sequence must strictly increase |
| `modality` | `github-environment` | ADR 0019 B2; no signers (no second modality, no fallback) |
| `environment` | `gcp-candidate` | the execute job's environment, whose approval SG4 reads |
| `approvers` | `matheusjo83`, ID 139911423 | the only required reviewer of both environments (checked through the API, 2026-12-21) |
| `policy_pin` | SHA-256 `f18f1eba07b037667a5113f87c739a8ea2f08a21d10d4339a664548dfe05d28e`, valid until `2027-01-31T00:00:00Z` | canonical digest (`policy.digest`) of committed policy 1.3.0 |
| `verifier_pin` | SHA-256 `cb00427fb8d35acc09a28193d7547a559c3d3e0ee48d467926dfa832f4229deb`, version `1.9.0` | `verifier.bundle_sha256()` of this code; `IMPLEMENTATION_VERSION` 1.9.0 |
| `runner` | `ubuntu-24.04`, OpenSSH at least `8.9` | the floor the trust code already requires; `ssh-keygen` is measured but not used by this modality |
| `revoked`, `superseded_*` | empty | first version |

## 2. Acceptance (shown offline)

`tests/test_trust_anchor_gcp.py`, 17 tests:

- the committed bytes parse as a runner anchor **without** test principals and pass the full `trust.validate`;
- the policy pin equals the canonical digest of the committed policy, and the verifier pin equals this code's
  bundle digest and version;
- the real bytes, committed on a synthetic `main`, load as a rollback-checked trust with the owner as the only
  approver;
- rollback protection with the real content: same or lower sequence, revert to sequence 1, deletion (also when
  re-added with a higher sequence), identity change, working-tree tamper, a second modality, a shallow clone and a
  disabled anchor all refuse;
- on a full clone of this repository the anchor history check gives sequence 1; on CI's shallow clone it refuses
  with `trust_history_incomplete`, which is what the runner would do. The `candidate` workflow checks out with
  `fetch-depth: 0`.

The committed-state test in `tests/test_security_gate_signing.py` now expects exactly this one file under
`security/` (it expected none), and still forbids tracked key material.

Mutation check: 11 mutants (approver ID, policy pin, verifier pin, validity, environment, sequence, sequence
comparison, identity check, deletion check, tamper check), all caught after one strengthening (deletion re-added
with a higher sequence). Sources restored and compared byte for byte.

## 3. Next update: sequence 2 (required)

The anchor pins policy 1.3.0. The **next policy change** (the run-authorization PR: scanner grants with a database
snapshot, enabling approvals) changes its digest, so the same PR must move the anchor to **sequence 2**: new
`policy_pin`, old `f18f1eba…` in `superseded_policies`, `issued_at` updated, identity unchanged. A change of the
verifier bundle needs the same step for `verifier_pin`. `test_trust_anchor_gcp.py` fails on purpose until both
move together. Without the update the driver refuses (`policy is not the pinned one`).

## 4. Not done

No policy change, no approval enablement, no grant, no run, no workflow dispatch, no environment change.
