# R1 DuckDB D (ADR 0018): duckdb-python 1.5.6 with httpfs, postgres_scanner and ducklake statically linked.
# Built only by tools/security/gate/build_pipeline.py: every input below inputs/ was fetched download-only and
# checked by SG0 against lock.json; build steps run with --network=none. Bases pinned by digest (read-only
# registry lookup 2026-12-17; the runtime base equals the pipeline image's pin in upstream.lock).
FROM python:3.12-bookworm@sha256:d1f53c761efb83cc3c238a8ee02e85384c7482f2b282fcbc817e5a38e3d55cd7 AS build
ARG SOURCE_DATE_EPOCH
COPY inputs/ /inputs/
COPY build.sh build-requirements.txt assets.txt vcpkg.json extensions.cmake gen_inventory.py /opt/build/
RUN sh /opt/build/build.sh

FROM python:3.12-slim@sha256:5b5fe805d367f8f5a359ded6ab2652b7f9a206453ee6ee789c0045ba6ec15016
ARG SOURCE_DATE_EPOCH
COPY --from=build /out/ /opt/pdr-wheel/
RUN python3 -m pip install --no-index --no-deps --no-cache-dir --require-hashes -r /opt/pdr-wheel/requirements.txt \
    && useradd --uid 10001 --no-create-home pdr && mkdir -p /opt/pdr-ext && chmod 0555 /opt/pdr-ext
COPY selfcheck.py /opt/pdr/selfcheck.py
USER 10001
CMD ["python3", "-I", "/opt/pdr/selfcheck.py"]
