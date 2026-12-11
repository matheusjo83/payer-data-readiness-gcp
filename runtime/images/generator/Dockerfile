# syntax=docker/dockerfile:1
# Data-generation image (A-09 §6.4): the pipeline runtime image plus Java and the Synthea jar, for
# the `synthea` step only (pdr-step refuses every other step: PDR_IMAGE_ROLE=generator). The same
# jar (upstream's checksum), the same upstream script and seeds as before the split: the generated
# data must stay byte-identical (checked, doc 27 §4). Separating it keeps Java and Synthea's
# embedded libraries out of the runtime image; it does not fix them: this image keeps their
# findings and runs isolated (no network egress, write access to its output only; doc 27 §5).
#
# PIPELINE_IMAGE: the runtime image built from runtime/images/pipeline (tools/images/build_and_scan.py).
ARG PIPELINE_IMAGE
FROM ${PIPELINE_IMAGE}

ARG SYNTHEA_VERSION=v4.0.0
ARG SYNTHEA_SHA256=ed43c20ad40ba5c3bc724503a5af032715fe3c491620b766148e7c2361e6ecc1

USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends openjdk-21-jre-headless \
    && rm -rf /var/lib/apt/lists/*
# Synthea jar pre-staged with upstream's own checksum (scripts/generate_synthea.sh checks it again).
# Downloaded with Python (no curl in the image: fewer packages to patch).
RUN mkdir -p /opt/upstream/tools \
    && python -c "import urllib.request,sys; urllib.request.urlretrieve(sys.argv[1], sys.argv[2])" \
       "https://github.com/synthetichealth/synthea/releases/download/${SYNTHEA_VERSION}/synthea-with-dependencies.jar" \
       /opt/upstream/tools/synthea-with-dependencies-${SYNTHEA_VERSION}.jar \
    && echo "${SYNTHEA_SHA256}  /opt/upstream/tools/synthea-with-dependencies-${SYNTHEA_VERSION}.jar" | sha256sum -c - \
    && chown -R 10001 /opt/upstream/tools
USER 10001
ENV PDR_IMAGE_ROLE=generator
