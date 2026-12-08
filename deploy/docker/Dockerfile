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

# Alpine rather than scratch: Week 3 adds Semgrep here, and busybox wget serves
# the Compose healthcheck.
FROM alpine:3.22
RUN apk add --no-cache ca-certificates \
    && addgroup -S -g 10001 cryptomap \
    && adduser -S -D -H -u 10001 -G cryptomap cryptomap
COPY --from=build /out/cryptomap /usr/local/bin/cryptomap
USER 10001:10001
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/cryptomap"]
CMD ["serve"]
