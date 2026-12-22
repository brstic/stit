# syntax=docker/dockerfile:1
#
# The Go binaries of STIT: stit (CLI), stit-control, stit-signer, stit-relay,
# stit-gateway, stit-broker, stit-license-signer, stit-egress,
# stit-podsigner. One image, the process is
# chosen by the command. Build from the repository root:
#
#   docker build -f deploy/docker/services.Dockerfile -t stit/stit:dev .
#
# The build context is trimmed by services.Dockerfile.dockerignore next to this file.

ARG GO_VERSION=1.27.3
ARG DEBIAN_VERSION=13

FROM golang:${GO_VERSION} AS build
ARG VERSION=0.1.0
WORKDIR /src
# The toolchain of the image is the toolchain of the build: nothing is
# downloaded behind the back of the version pinned above.
ENV GOTOOLCHAIN=local CGO_ENABLED=0 GOFLAGS=-mod=readonly
COPY go.mod go.sum ./
RUN --mount=type=cache,target=/go/pkg/mod go mod download
COPY . .
RUN --mount=type=cache,target=/go/pkg/mod --mount=type=cache,target=/root/.cache/go-build \
    go build -trimpath \
      -ldflags "-s -w -X github.com/brstic/stit/internal/run.Version=${VERSION}" \
      -o /out/ \
      ./cmd/stit ./cmd/stit-control ./cmd/stit-signer ./cmd/stit-relay \
      ./cmd/stit-gateway ./cmd/stit-broker ./cmd/stit-license-signer \
      ./cmd/stit-egress ./cmd/stit-podsigner

FROM debian:${DEBIAN_VERSION}-slim
# ca-certificates: the identity provider and webhooks are reached over public
# TLS. Nothing else is installed: container health checks use the binaries'
# own --probe flag, so the image carries no HTTP client.
RUN apt-get update \
 && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/*
# A fixed, unprivileged uid: key files are owned by it and are mode 0600, so
# the number must be the same in every image and volume of a deployment.
RUN groupadd --gid 10001 stit \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin stit \
 && install -d -o stit -g stit -m 0700 /etc/stit /var/lib/stit
COPY --from=build /out/ /usr/local/bin/
# The example policy, so that an evaluation can propose it from inside a
# container.
COPY examples/workshop /usr/share/stit/examples/workshop
USER 10001:10001
WORKDIR /var/lib/stit
# No ENTRYPOINT: the deployment names the binary, e.g.
#   command: ["stit-control", "--config", "/etc/stit/control.yaml"]
CMD ["stit", "--help"]
