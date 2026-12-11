# syntax=docker/dockerfile:1
# API image (0.3-06): upstream's fhir/gateway image (fhir-auth and the three gateways) with the code
# copied in at the paths upstream mounts it (/opt/gateway, /opt/auth), because Cloud Run has no bind
# mounts. DERIVED image: the base layer is upstream's own Dockerfile, built unchanged by
# tools/images/build.sh as pdrgcp/fhir-python-upstream; commands and paths stay upstream's.
# Keys and client files (/opt/gateway-keys, /opt/auth-data, /opt/auth-endpoints) are runtime data,
# never baked in.
ARG BASE=pdrgcp/fhir-python-upstream:0.3.0-local
FROM ${BASE}
COPY --from=upstream fhir/gateway /opt/gateway
COPY --from=upstream fhir/auth /opt/auth
USER 10001
