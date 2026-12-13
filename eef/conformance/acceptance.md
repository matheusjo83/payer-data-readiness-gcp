# EEF conformance: acceptance criteria (kit 1.0, contract pdr.cec/1.0)

A provider implementation (GCP, AWS, Azure or another) is **conformant** when, in its own
repository, with the transfer kit vendored unchanged:

1. `python3 -I eef/conformance/run.py eef/fixtures/synthetic/valid <its documents dir> --json conformance.json`
   exits 0 (checks K1–K9, see `run.py`; K9 proves the vendored shared parts are unmodified).
2. Every experiment it reports has a `pdr.cec/1.0` document with `provider.name` set to its cloud,
   and its cloud-specific fields only under `platform.<cloud>` (validated by its own
   `contracts/platform/<cloud>-v1.schema.json` when it publishes one).
3. Each of the 13 checkpoints is present, with `not_collected`/`not_applicable` and a reason when
   it was not recorded.
4. Missing values are `null` with a status; nothing missing is written as `0`.
5. Test outcomes are copied as recorded; a failed test stays failed; derivation never
   reclassifies.
6. Costs separate envelope, estimate, provisional observation and billed figures; billed
   figures stay `pending` until reconciled.
7. Reports are produced by `eef.core.report` (or a renderer that passes K6 and K7) and carry a
   `MANIFEST.json` from `eef.core.manifest` whose entries are all `clean`.
8. Its sanitizer pack covers its own identifiers (account ids, ARNs, subscription ids, tenant
   ids, resource ids, endpoints) and has tests showing each is replaced.
9. Its diagrams use `eef.core.diagram` with its own style pack: same editorial structure, its own
   colours and icon slots; nothing drawn without evidence.
10. It does not modify `eef/core`, `eef/contracts`, `eef/templates` or `eef/conformance`. Changes
    to those go through the owner as a new kit version (see `contracts/compatibility.md` and
    `GOVERNANCE.md`), and it keeps an `eef.lock` that matches the vendored `KIT-MANIFEST.json`.

Conformance proves the evidence follows the contract. It does not prove the measurements are
true, and it does not authorize any cloud operation.
