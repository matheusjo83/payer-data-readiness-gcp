# 35. EEF kit 1.0.0: handoff to the AWS and Azure projects

Status: 2026-12-13 (A-16.1). This handoff is for payer-data-readiness-aws and
payer-data-readiness-azure. This repository changes nothing in them. The release page of tag
`eef-kit-v1.0.0` is the record of the publication; this file is written before the tag is created
and is valid only for the digest below.

## 1. Identification

| item | value |
|---|---|
| Release | https://github.com/matheusjo83/payer-data-readiness-gcp/releases/tag/eef-kit-v1.0.0 |
| Assets | `.../releases/download/eef-kit-v1.0.0/eef-kit-1.0.0.tar`, `.../eef-kit-1.0.0.tar.sha256`, `.../KIT-MANIFEST.json` |
| Tag | `eef-kit-v1.0.0` (its own release line; application releases stay `v0.x`, v0.4.0 is Latest) |
| Source commit | the `main` commit the tag points to (`git ls-remote --tags <repo> eef-kit-v1.0.0`); also stated in the release notes |
| Tar SHA-256 | `70718580dc69b2d28c3659f6094426a7eb27850d141d4e6fcf8534206805e7ad` |
| Contract | `pdr.cec/1.0` |
| Kit | `1.0.0` (64 files, plus `README-KIT.txt` and `KIT-MANIFEST.json` in the tar) |
| Reference adapter | `eef.providers.gcp 1.0.0` at kit publication; 1.0.1 since A-19 (EEF-17 provenance roles only; not in the kit) |
| Licence | MIT (`eef/LICENSE`) |

## 2. Environment

- Python 3.12 or later (tested on 3.12, 3.13 and 3.14). Standard library only.
- No network, no cloud SDK and no credentials are needed to install, validate or render.
- POSIX shell tools: `sha256sum` and `tar` (`tar` is only used to list the contents).

## 3. Installation (in a branch of the adopting repository)

```
mkdir -p "$TMP/eef-dl" && cd "$TMP/eef-dl"            # new, empty directory outside the repository
# download the three assets of tag eef-kit-v1.0.0 here
sha256sum -c eef-kit-1.0.0.tar.sha256                   # must print OK
grep -q 70718580dc69b2d28c3659f6094426a7eb27850d141d4e6fcf8534206805e7ad eef-kit-1.0.0.tar.sha256
tar -tvf eef-kit-1.0.0.tar                              # relative paths only, regular files, 0644, 0/0
python3 -I -c "import tarfile,sys; tarfile.open(sys.argv[1]).extractall(sys.argv[2], filter='data')" eef-kit-1.0.0.tar kit
cd kit && env -i PATH=/usr/bin:/bin HOME="$(mktemp -d)" python3 -I eef/conformance/run.py eef/fixtures/synthetic/valid
python3 -I -c "import json,sys; a,b=(json.load(open(x)) for x in sys.argv[1:3]); assert a['files']==b['files'] and b['tar']['sha256']=='70718580dc69b2d28c3659f6094426a7eb27850d141d4e6fcf8534206805e7ad'; print('manifest OK')" KIT-MANIFEST.json ../KIT-MANIFEST.json
```

Then copy `kit/eef/` and `kit/KIT-MANIFEST.json` to the repository root. The repository's own
`LICENSE` stays as it is. Never edit the vendored parts.

## 4. `eef.lock` (repository root)

```json
{"kit": "eef", "version": "1.0.0", "contract": "pdr.cec/1.0",
 "tar_sha256": "70718580dc69b2d28c3659f6094426a7eb27850d141d4e6fcf8534206805e7ad",
 "kit_manifest_sha256": "<sha256sum of the vendored KIT-MANIFEST.json>",
 "source": {"repository": "matheusjo83/payer-data-readiness-gcp", "tag": "eef-kit-v1.0.0", "commit": "<40-hex commit of the tag>"},
 "adapter": {"name": "eef.providers.aws", "version": "<adapter version>"}}
```

## 5. Conformance criteria

A provider is conformant when, with the kit vendored unchanged,
`python3 -I eef/conformance/run.py eef/fixtures/synthetic/valid <its documents> --json conformance.json`
exits 0. The checks are:

- **K1–K4:** contract, fixtures and validator integrity; the core never imports a provider.
- **K5–K8:** applied to its own documents. Schema and semantic rules; reports deterministic,
  free of active content and sanitized; missing values null, never zero; retrospective documents
  labelled.
- **K9:** every shared file matches `KIT-MANIFEST.json`, no file was added to a shared part, and
  `eef.lock` matches.

The full criteria are in `eef/conformance/acceptance.md`, inside the kit.

## 6. CI integration

Add one step to the repository's CI (standard library, no secrets, no cloud identity):

```
python3 -I eef/conformance/run.py eef/fixtures/synthetic/valid docs/evidence/eef --json conformance.json
```

Whether it becomes a required check is the owner's decision in that repository's ruleset.

## 7. Reconciling with the EEF work already in progress in the AWS repository

The AWS EEF is being developed independently. The aim is to keep that work, not to restart it.
The published kit replaces only the shared parts. The steps below are for the AWS agent, under
that repository's own authorization:

1. **Inventory before change.** List what exists in the AWS repository and map each component to
   one of four groups:
   - (a) kit shared parts: contract, core, templates, conformance;
   - (b) adapter: collectors, pattern pack, style, platform schema;
   - (c) retrospective builders;
   - (d) AWS evidence and documents.
   Record the map in that repository before touching files.
2. **Shared parts (a).** Use the vendored kit instead of local equivalents. Compare behaviour
   first, with the AWS documents run through the kit's validator and report. A local feature the
   kit lacks is not copied into the vendored core. It goes to `platform.aws` or `extensions.*`
   in the documents, or to the adapter. If it belongs in the shared core, it is proposed to the
   source repository as a new kit version (GOVERNANCE §7).
3. **Adapter (b) and builders (c).** Keep them under `eef/providers/aws/`, following
   `eef/providers/_template/` (catalogue fields, `collect(ctx, mode="offline")`, `PACK`,
   `STYLE`). Set `ADAPTER_VERSION` and `REQUIRES_KIT = "1.0"`.
4. **Existing documents (d).** If they use another format, write a deterministic migration that
   produces new `pdr.cec/1.0` documents. Each new document names the original and its SHA-256 in
   `provenance.sources`. Originals stay unchanged, and nothing missing becomes zero.
5. **Prove it.** Run K1–K9 on the synthetic fixtures (including `aws-minimal.json`) and on the
   AWS documents. Then compare a report from the AWS work with the same document rendered by the
   kit.
6. **Divergence.** Any change the AWS work needs in the shared parts is raised to the source.
   Nothing is patched locally: K9 would fail and the clouds would no longer be comparable.

## 8. Azure

Azure starts only after the GCP or AWS implementation is complete (owner, A-16.1 §6). It then
follows sections 3–6 with `eef/providers/azure/` and `azure-minimal.json`.

## 9. Fix propagation (`eef/GOVERNANCE.md` §7)

1. Report a defect to the source repository with a synthetic reproduction.
2. The fix is published as a new kit version (security fixes are PATCH releases).
3. Each adopter updates in one pull request: new verified tar, updated `eef.lock`, conformance
   and its own tests.
4. Published tags and assets are never overwritten.

## 10. Known limitations of kit 1.0.0

- AWS and Azure compatibility is validated by synthetic fixtures only. The kit has no
  authenticated collectors; the GCP collectors are offline adapters and are not shipped.
- Sanitization is pattern-based. Identifiers no rule knows must be registered with
  `add_secret()`. The IPv6 rule flags Python slices such as `[::2]` (false positive; candidate
  fix in 1.0.1, EEF-18).
- Thread-isolated collectors that overrun are abandoned, not killed. Use read-only collectors or
  `isolation="process"` (fork, POSIX).
- No PNG or PDF output, and no official provider icons (licence review pending, EEF-12).
- Python versions below 3.12 are not tested.
