# syntax=docker/dockerfile:1
# Build context is the repository root (see docs/deploy.md):
#   docker build -f deploy/docker/Dockerfile .
#
# Multi-arch: the build stage always runs on the builder's own architecture and
# cross-compiles a static binary for the target, so `--platform
# linux/amd64,linux/arm64` needs no emulation and no per-arch downloads.

FROM --platform=$BUILDPLATFORM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG COMMIT=unknown
# The homepage, CSS, migrations and config defaults are embedded in the binary.
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH go build -trimpath \
    -ldflags "-s -w -X github.com/Parag08/cryptomap/internal/version.Version=$VERSION -X github.com/Parag08/cryptomap/internal/version.Commit=$COMMIT" \
    -o /out/cryptomap ./cmd/cryptomap

# Alpine rather than scratch: the code scanner runs Semgrep and git as
# subprocesses, and busybox wget serves the Compose healthcheck.
FROM alpine:3.22
# Semgrep is pinned to the version the rule pack is tested with (the `rules`
# job in .github/workflows/ci.yml); change both together. Its wheel carries a
# static semgrep-core for musl on amd64 and arm64.
ARG SEMGREP_VERSION=1.188.0
RUN apk add --no-cache ca-certificates git python3 \
    && python3 -m venv /opt/semgrep \
    && /opt/semgrep/bin/pip install --no-cache-dir --no-compile "semgrep==${SEMGREP_VERSION}" \
    && ln -s /opt/semgrep/bin/semgrep /usr/local/bin/semgrep \
    && addgroup -S -g 10001 cryptomap \
    && adduser -S -D -H -u 10001 -G cryptomap cryptomap
# The user has no home directory and the root filesystem is read-only under
# Compose: Semgrep's settings file and git's config lookups go to /tmp, as do
# clones and the unpacked rule pack.
ENV HOME=/tmp \
    SEMGREP_SEND_METRICS=off \
    PYTHONDONTWRITEBYTECODE=1
COPY --from=build /out/cryptomap /usr/local/bin/cryptomap
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/cryptomap"]
CMD ["serve"]
