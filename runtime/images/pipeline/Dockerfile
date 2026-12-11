# syntax=docker/dockerfile:1
# Pipeline runtime image (0.3-06): the pinned upstream checkout, its Python requirements as upstream
# pins them, and pdr-step + the docker shim (0.3-03). No Java and no Synthea: data generation runs
# in the separate generator image (runtime/images/generator, A-09 §6.4); pdr-step refuses the
# `synthea` step here (PDR_IMAGE_ROLE=runtime). DERIVED image: upstream ships
# no pipeline image (its steps run on the host). Nothing of upstream is changed: its files are
# copied as they are at the pinned commit and its Makefile targets run unchanged through pdr-step.
#
# Build contexts: the default context is this repository; `upstream` is the checkout at the SHA in
# upstream.lock (tools/images/build.sh verifies it). Base pinned by the digest in upstream.lock.
FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016

ARG UPSTREAM_SHA

# make runs the upstream targets; git is not needed (the SHA is a file).
RUN apt-get update \
    && apt-get install -y --no-install-recommends make ca-certificates \
    && rm -rf /var/lib/apt/lists/*

COPY --from=upstream requirements.txt /opt/upstream/requirements.txt
RUN pip install --no-cache-dir --disable-pip-version-check -r /opt/upstream/requirements.txt

COPY --from=upstream . /opt/upstream
RUN test -n "${UPSTREAM_SHA}" && echo "${UPSTREAM_SHA}" > /opt/upstream/.upstream-sha

COPY runtime/pdr_step /opt/pdr/pdr_step
COPY runtime/bin /opt/pdr/bin
RUN useradd --uid 10001 --create-home pdr && chown -R pdr /opt/upstream
USER 10001
WORKDIR /opt/upstream
# The shim shadows the docker CLI (deny by default: only mapped names, PDR_SHIM_MAP).
ENV PATH=/opt/pdr/bin:$PATH PYTHONPATH=/opt/pdr PDR_UPSTREAM=/opt/upstream PDR_RESULTS=/opt/upstream/results \
    PDR_PYTHON=/usr/local/bin/python PDR_IMAGE_ROLE=runtime
ENTRYPOINT ["pdr-step"]
CMD ["steps"]
