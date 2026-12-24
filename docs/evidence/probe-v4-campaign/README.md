# Campaign of probe version 4, run window E

Evidence of run 51575778068 of `candidate`, for `probe-b2`, on 2026-12-24 (doc 103). Synthetic candidate, no GCP. **All criteria met, in one run with two approvals and no re-run.**

- `campaign.json`: jobs with their steps, artifacts and approval listings. Selected fields, not the raw answers.
- `build-record.json`, `build-summary.txt`, `execute-*` (records, SG5, command, output, text shown): files published by the jobs, byte for byte. GitHub deletes its copies on 2026-12-31.
- `*-log-extract.txt`: the lines of the gate and of the container in the log, without GitHub's times.
- `probe-check.json`: result of `tools/evidence/probe_check.py --version 4 --summary`. A test repeats it.
- `triage-of-the-window.json`: the two temporary entries for SQLite, as they were used. No longer in force.

**Not here:** the scan files and the results of SG1 and SG3, which the workflow does not publish. Only their hashes are in the records.

**Limit:** this shows that the declared health check was disabled by the option and was not seen running. It does not show that Docker would have run the check without the option.
