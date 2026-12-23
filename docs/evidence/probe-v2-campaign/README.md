# Campaign of probe version 2, run window C

Evidence of run 51436099481 of `candidate`, for `probe-b2`, on 2026-12-23 (doc 93). Synthetic candidate, no GCP. **The campaign stopped after attempt 1: IS.7 was inconclusive.**

- `campaign.json`: jobs, approval listings and artifacts. Selected fields, not the raw answers.
- `build-*`, `attempt1-*`, `container-command.json`, `container-output.json`: files published by the jobs, byte for byte. GitHub deletes its copies on 2026-12-30.
- `execute-log-extract.txt`: the lines of the gate and of the container in the log, without GitHub's times.
- `probe-check.json`: result of `tools/evidence/probe_check.py`. A test repeats it on these files.

**Not here:** the scan files and the results of SG1 and SG3, which the workflow does not publish. Only their hashes are in the records.
