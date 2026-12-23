# Campaign of probe version 3, run window D

Evidence of run 51445449879 of `candidate`, for `probe-b2`, on 2026-12-23 (doc 96). Synthetic candidate, no GCP. **All criteria met in two executions; V2.5 passed.**

- `campaign.json`: jobs, artifacts and the nine approval listings, before and after each approval. Selected fields, not the raw answers.
- `build-*`, `attempt1-*`, `attempt3-*` (records, SG5, command and output): files published by the jobs, byte for byte. GitHub deletes its copies on 2026-12-30.
- `attempt*-log-extract.txt`: the lines of the gate and of the container in the log, without GitHub's times. Attempt 2 was refused on purpose.
- `attempt*-probe-check.json`: results of `tools/evidence/probe_check.py`; that of attempt 3 also compares it with attempt 1. A test repeats them.
- `deletion.json`: record of the one artifact deleted from GitHub, which is kept here and in two local copies.

**Not here:** the scan files and the results of SG1 and SG3, which the workflow does not publish. Only their hashes are in the records.
