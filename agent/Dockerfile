# LabWarden Docker agent: catalogs the images of running containers through the
# Docker socket every LABWARDEN_INTERVAL seconds and pushes the SBOMs.
# Bump SYFT_VERSION (and its digest) together with the server's GRYPE_VERSION.
ARG SYFT_VERSION=v1.58.0
ARG SYFT_DIGEST=sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03
FROM anchore/syft:${SYFT_VERSION}@${SYFT_DIGEST} AS syft

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# The pinned base image can lag behind Alpine's security updates: install them.
RUN apk upgrade --no-cache \
 && apk add --no-cache ca-certificates curl jq gzip tzdata
COPY --from=syft /syft /usr/local/bin/syft
COPY labwarden-agent.sh /usr/local/bin/labwarden-agent
COPY docker/entrypoint.sh /usr/local/bin/entrypoint
RUN chmod 755 /usr/local/bin/labwarden-agent /usr/local/bin/entrypoint
ENV LABWARDEN_IN_CONTAINER=1 \
    LABWARDEN_SCAN_PATHS="" \
    LABWARDEN_SCAN_DOCKER=true \
    LABWARDEN_KIND=docker \
    LABWARDEN_INTERVAL=21600 \
    LABWARDEN_SPOOL=/var/lib/labwarden/spool \
    TMPDIR=/var/lib/labwarden/tmp \
    XDG_CACHE_HOME=/var/lib/labwarden/cache
# Image exports and syft's layer extraction go to TMPDIR, on the state volume,
# so the container can run with a read-only root filesystem.
VOLUME /var/lib/labwarden
ENTRYPOINT ["/usr/local/bin/entrypoint"]
