# LabWarden dashboard: React UI + Go server + grype (matching) and syft
# (cataloging central images). Bump both together with the agent's SYFT_VERSION.
# Images are pinned by tag and by the digest of their multi-arch index
# (docker buildx imagetools inspect <image>).
# Multi-arch: the web and server stages run on the build platform (the UI does
# not depend on the architecture, Go cross-compiles); grype, syft and alpine
# are pulled per target platform.
ARG GRYPE_VERSION=v0.124.0
ARG GRYPE_DIGEST=sha256:4a04a5aa499cf7b31034a7a64adc098d642ab35b76535db878503dfacf8e9a77
ARG SYFT_VERSION=v1.58.0
ARG SYFT_DIGEST=sha256:1be4f32a53fdf0e20751603b88a26853044648089a017cc5cad7f5778a9fda03

FROM --platform=$BUILDPLATFORM node:24-alpine@sha256:deb5d6677935319519001805859a80efb24b45a7e9e291f574809f3b938eba6f AS web
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
# release.yml passes the agent image it just published (tag@index digest), so the
# agent snippets of a release name its own agent. Empty: the pin in web/src/lib/agent.ts.
ARG AGENT_IMAGE=
RUN case "$AGENT_IMAGE" in \
      ""|ghcr.io/coronas2k/labwarden-agent:*@sha256:*) ;; \
      *) echo "AGENT_IMAGE must be ghcr.io/coronas2k/labwarden-agent:<tag>@sha256:<digest>" >&2; exit 1 ;; \
    esac \
    && VITE_AGENT_IMAGE="$AGENT_IMAGE" npm run build

FROM --platform=$BUILDPLATFORM golang:1.27-alpine@sha256:8a75a689dd0c842764e6df05ff6d8a06fd2c2824f3668352f747bef28e6b39fa AS server
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
# Declared after the download so that layer is shared by every target platform.
ARG TARGETOS TARGETARCH
# Compile the direct dependencies (modernc sqlite dominates) in a layer that
# only go.mod and go.sum invalidate; a source change then compiles our code only.
# Modules whose root is not a package (go-containerregistry, docker/cli) are
# left out here and compile with our code.
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
      $(go list -e -f '{{if not .Error}}{{.ImportPath}}{{end}}' \
        $(go list -m -f '{{if not (or .Main .Indirect)}}{{.Path}}{{end}}' all))
COPY server/ server/
COPY agent/ agent/
COPY web/embed.go web/
COPY --from=web /web/dist web/dist
ARG VERSION=dev
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /out/labwarden ./server/cmd/labwarden

FROM anchore/grype:${GRYPE_VERSION}@${GRYPE_DIGEST} AS grype
FROM anchore/syft:${SYFT_VERSION}@${SYFT_DIGEST} AS syft

FROM alpine:3.25@sha256:deacde40308b959536d03736c06b3d40e090189155a25fe244ec5c606cf9dc2e
# The pinned base image can lag behind Alpine's security updates: install them.
RUN apk upgrade --no-cache \
 && apk add --no-cache ca-certificates tzdata \
 && addgroup -S -g 10001 labwarden && adduser -S -u 10001 -G labwarden -h /data labwarden \
 && mkdir -p /data && chown labwarden:labwarden /data
COPY --from=grype /grype /usr/local/bin/grype
COPY --from=syft /syft /usr/local/bin/syft
COPY --from=server /out/labwarden /usr/local/bin/labwarden
# TMPDIR on the volume: Grype DB downloads and central image pulls are large,
# and the root filesystem can then be read-only with only a small /tmp.
ENV LABWARDEN_DATA=/data \
    LABWARDEN_ADDR=:8080 \
    TMPDIR=/data/tmp \
    GRYPE_DB_CACHE_DIR=/data/grype-db \
    GRYPE_CHECK_FOR_APP_UPDATE=false \
    SYFT_CHECK_FOR_APP_UPDATE=false
USER labwarden
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s CMD ["/usr/local/bin/labwarden", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/labwarden"]
