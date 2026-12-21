# Probe B2 (doc 63): minimal synthetic candidate for the V1/V2 validation. Built only by
# tools/security/gate/build_pipeline.py, like any candidate: base pulled by digest beforehand, no build step.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
COPY probe.py inventory.json /opt/probe/
USER 10001
CMD ["python3", "-I", "/opt/probe/probe.py"]
