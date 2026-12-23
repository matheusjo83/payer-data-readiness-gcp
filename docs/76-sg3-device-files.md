# 76. SG3: the five device files of the apko base, and review of the remaining gates

Status: **proposed; it takes effect only with the owner's merge**. Authorized by the owner on 2026-12-23 (doc 05, "Closing of
window A and device files"), from `main` `062679d`, after the closing of window A (doc 75). Offline: no image download, build,
scan, dispatch, rerun or GCP operation. R1 stays blocked. Policy, anchor, verifier and workflows are not changed.

Labels: **M** measured or read in the exact source version; **H** hypothesis, provable only by a run.

## 1. Cause: proved and probable

| Statement | Status |
|---|---|
| SG3 found a character device, a block device or a FIFO in a layer of the probe image and refused it (run 51358449678) | proved [M] |
| The base is built by apko v1.5.22 | proved by the signed provenance (doc 73 §3) [M] |
| apko v1.5.22 creates five character devices in every image it builds from scratch | proved in the source [M]: `initDeviceFiles` in [implementation.go](https://github.com/chainguard-dev/apko/blob/v1.5.22/pkg/apk/apk/implementation.go) and `installCharDevices` in [chardevices.go](https://github.com/chainguard-dev/apko/blob/v1.5.22/pkg/build/chardevices.go) |
| Those five entries are what SG3 refused | **probable, not proved** [H]: the log gave no path and the layers were not inspected |

apko writes them as below: tar type "character", root as owner, relative name, no extended attributes. They belong to no
package, so they go to the last of the 11 base layers, after their directory `dev`.

| Path | Major:minor | Permissions |
|---|---|---|
| `dev/console` | 5:1 | 0620 |
| `dev/null` | 1:3 | 0666 |
| `dev/random` | 1:8 | 0666 |
| `dev/urandom` | 1:9 | 0666 |
| `dev/zero` | 1:5 | 0666 |

**If the hypothesis is wrong, SG3 still refuses**, and the message now names the path, type, numbers, permissions, owner and
layer. One known variant: `installCharDevices` creates a *missing* device with permissions 0. In v1.5.22 the five already exist
at that point, so it should not occur. It is not accepted; it would be refused and shown.

## 2. Are they needed? Can they be removed?

- **Not needed at run time.** Docker mounts its own `/dev` over the image's
  ([defaults.go](https://github.com/moby/moby/blob/v28.0.4/oci/defaults.go)), and the probe reads none of them.
- **A later layer cannot remove them.** SG3 inspects each layer, so a deletion marker does not hide the entry below. This
  is deliberate and is kept.
- **Only a rebuilt filesystem would.** Copying the base, directory by directory, into an empty image would drop them, but the
  layers would no longer be the ones the supplier signed. It could also change links, permissions or attributes and needs a new
  recipe, policy and anchor.

**Decision: accept them strictly.** Integrity with the signed base is worth more than removing five inert entries.

## 3. The rule

`DEVICES` in `tools/security/gate/sg3_image.py` is a constant with the table of §1. A device is accepted only if all are true:

- character device, with exactly the listed name **as written** in the archive (an alias such as `./dev/null` is refused);
- exact major, minor and permissions; owner 0:0;
- no content, link name or extended header other than times and owner names;
- `dev` is a real directory; the entry replaces nothing, except the same device from an earlier layer.

Refused as before: FIFOs, block devices and any other device, even when a later layer deletes it. Newly refused: a device named
as a deletion marker, a link in place of one of the five, a hard link to one, and any entry that replaces one or sits below it.
A symbolic link elsewhere that points to `/dev/null` was never refused and still is not: SG3 records links and never follows them.

- **The inspection creates no device.** It reads the archive in memory; a test makes every creation or extraction call fail.
  The Docker daemon does unpack them when it pulls, builds and loads the image, as for any image.
- **The scanner still receives the whole archive.** Nothing is filtered; a test compares the bytes.
- **The rule applies to every candidate**, not only to the probe. It authorizes no build or run; R1 stays blocked.

## 4. Tests

`tests/test_sg3_devices.py`: 28 tests of the rule, plus the probe pipeline up to SG4 with a synthetic image of the same shape
(compressed layers, one partial package database per layer, links, the five devices). Mutation: 30 of 30 altered versions
of the module were detected [M].

## 5. Is SG3 inside the protected verifier?

**No.** The verifier bundle (22 files, digest `7951e120…`) does not contain `sg3_image.py`. Its digest is unchanged, so neither the
verifier version nor the anchor moves, and no pin is bypassed. What binds SG3 to the evidence:

| Link | What it proves | Limit |
|---|---|---|
| Commit of the run, in the provenance and in the approval's context | which SG3 ran: the one of `main` at that commit | depends on the protection of `main` and on the workflow |
| Result hash of SG3, in the record that SG4 verifies | the evidence was not altered afterwards | does not prove that the module was the right one |
| **New:** `module_sha256` and the list of `devices` in the result | the module and the accepted devices are visible, and can be compared with the commit | declared by the module itself; SG4 does not compare it |

**Remaining gap:** the anchor does not detect a change in SG3, SG1 or the build pipeline once it is merged. The review of the pull request is
the control. The version field in the evidence is also not enough, since it stays at 1.10.0.

**Recommendation, as a separate decision:** include the modules that produce evidence (`sg0_acquire`, `sg1_inspect`,
`sg2_build`, `sg3_image`, `unknown_severity`, `build_pipeline`, `candidate_run`) in the pinned set. That needs a new verifier version
and anchor sequence. It is not needed to resume the probe.

## 6. Review of the other steps against this image format

| Step | Checked | Result |
|---|---|---|
| Layer format | the 11 layers are tar+gzip in the signed manifest; SG3 refuses zstd | no conflict [M] |
| Names | apko writes relative names, directories before their contents | no conflict [M] |
| Entry types | only files, directories, links and the five devices | resolved by §3 [M in source] |
| Hard links | SG3 needs the target earlier in the archive. Names and their target belong to the same package, so to the same layer. Docker needs the same order to unpack, and it had unpacked the base before SG3 ran | very likely no conflict [H]; the message now names the entry |
| Size limits | 11 layers of at most 14 MB; limits of 128 layers and 500,000 entries | no conflict expected [H for the entry count] |
| User and platform | recipe sets user 10001; `linux/amd64`, no variant | no conflict [M] |
| Same image in both jobs | BuildKit v0.20.2 leaves the base layers as they are when it rewrites timestamps; only the probe's layer is written | no conflict [M in source]; equality across two runners is [H] |
| Archive and image ID | same exporter and format as in run 51337340974, which passed this point with the old base | no conflict [M] |
| Scanner: reading | the scanner's image library accepts character devices, compressed layers and hard links; it reports the configuration digest that SG1 expects | no conflict [M in source] |
| Scanner: packages | it reads `usr/lib/apk/db/installed`; the last layer has the complete database | no conflict [M in source] |
| Scanner: duplicates | program files owned by a package are not listed twice | no conflict [M in source] |
| Scanner: database | the import and the two scans never ran on the real runner since the fix of doc 68 | **not proved [H]** |
| SG1: findings | triage covers the findings known on 2026-12-23. A new High, Critical or unknown one blocks, by design | **can still block** |
| SG4 | verifies hashes and subject; the new evidence fields need no contract change | no conflict [M, test] |
| SG5 and execution | exact ID, platform, read-only, no network; `/usr/bin/python` is a link in the image, resolved inside the container | no conflict expected [H] |

**No other predictable incompatibility was found.** This is a reading of source and metadata, not a run: the steps after SG3
have not yet been executed with this base.

## 7. Next, each with its own authorization

1. Owner's review and merge of this pull request.
2. New window: policy 1.5.3 or later, anchor sequence 9 or later, new database snapshot. The vulnerability records expire at
   2026-12-30T14:16:37Z.
3. One dispatch of `probe-b2` for V1 and V2, then the closing.

Pending: cryptographic tests skipped in CI (doc 74 §6); the decision of §5.
