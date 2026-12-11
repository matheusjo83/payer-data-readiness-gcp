"""Workload contract for one pipeline step (backlog 0.3-03, doc 03 RQ-04).

`pdr-step run <step>` runs one upstream Makefile target **unchanged** in the upstream checkout and
writes `results/<step>.json`. Exit codes: 0 the step succeeded; 1 the step ran and failed; 2 the
step was refused (unknown step, a `docker` call the backend cannot map); 3 contract error
(configuration missing); 4 duplicate (another execution holds this intent's claim, nothing was
run; `pdr_step.claim`); 5 past cut-off (`PDR_STOP_NEW_AFTER`, the campaign cap's T1, reached or
unreadable: nothing was run, lease or not). A refusal is never a silent skip.

The `docker` shim (`pdr_step.shim`) is placed first on PATH inside the image: upstream's few
`docker` calls are mapped by a backend (local: the real docker; Cloud Run: the Admin API) or refused
with exit 2. Concept from the AWS implementation's workload contract (doc 17, idea only);
re-implemented here.
"""
