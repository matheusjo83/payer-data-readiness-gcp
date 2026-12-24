FROM cgr.dev/chainguard/python:latest@sha256:e4f5806c31dcca9ad007ed4a938c2631db164e0e8947a20e086607ca772c668f
COPY probe.py inventory.json /opt/probe/
ENV TZ=UTC PDR_PROBE_NOTE=synthetic-note-never-shown
HEALTHCHECK --interval=1s --timeout=5s --retries=1 CMD ["/usr/bin/python", "-I", "/opt/probe/probe.py", "--health"]
USER 10001
ENTRYPOINT ["/usr/bin/python", "-I", "/opt/probe/probe.py"]
