# Reference environment of the equivalence harness (doc 42 §2): upstream v3.10.0's Python
# requirements on the python:3.12-slim digest pinned in upstream.lock. Nothing of this repository's
# runtime (no pdr-step, no shim) and no upstream code: the code is mounted per case from a
# `git archive` export of the read-only clone. Built by tools/equivalence/reference_env.py image.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

COPY reference-requirements.lock requirements.txt /opt/reference/
RUN pip install --no-cache-dir --disable-pip-version-check --require-hashes --no-deps -r /opt/reference/reference-requirements.lock \
    && useradd --uid 10001 --create-home ref
USER 10001
WORKDIR /opt/upstream
