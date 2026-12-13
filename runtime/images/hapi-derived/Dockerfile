# Prototype (A-10 §13, offline, reversible): pinned upstream HAPI image with ONLY libbrotli1 replaced
# by the Debian security update 1.1.0-2+deb13u1 (CVE-2026-111497, KEV). No other change.
FROM debian:trixie-slim@sha256:8aa5a7bf5a1955bddbe7d74fcdd0b91ab30e74362a8b73af672b0481b35b44a0 AS fix
RUN apt-get update && cd /tmp && apt-get download libbrotli1=1.1.0-2+deb13u1 \
 && mkdir -p /stage/var/lib/dpkg/status.d && dpkg-deb -x libbrotli1_*.deb /stage \
 && dpkg-deb -f libbrotli1_*.deb > /stage/var/lib/dpkg/status.d/libbrotli1 \
 && printf 'Status: install ok installed\n' >> /stage/var/lib/dpkg/status.d/libbrotli1 \
 && (cd /stage && find usr -type f -exec md5sum {} + > /stage/var/lib/dpkg/status.d/libbrotli1.md5sums) \
 && sha256sum libbrotli1_*.deb
FROM hapiproject/hapi:v8.12.0-2@sha256:0ff86aac4c7bd13a1ee226444a70263bb46ed1c28ef543c30a44f865b80ca04e
COPY --from=fix /stage/usr/lib/x86_64-linux-gnu/ /usr/lib/x86_64-linux-gnu/
COPY --from=fix /stage/var/lib/dpkg/status.d/ /var/lib/dpkg/status.d/
LABEL org.opencontainers.image.title="pdrgcp hapi derived (libbrotli1 security update only)" pdr.derived-from="hapiproject/hapi:v8.12.0-2"
