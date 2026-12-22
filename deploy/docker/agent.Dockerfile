# syntax=docker/dockerfile:1
#
# The Rust binaries of STIT: stit-connector, stit-agent (with
# stit-nethelper and stit-watcher), stit-sandbox.
# Build from the repository root:
#
#   docker build -f deploy/docker/agent.Dockerfile -t stit/agent:dev .
#
# The build context is trimmed by agent.Dockerfile.dockerignore.
#
# stit-agent and stit-sandbox act on the host they run on (inventory from
# /proc, sandbox profiles applied to workloads); in a container they see the
# container. The image is meant for stit-connector; the other two are
# included for completeness and for running `stit-sandbox check`.

ARG RUST_VERSION=1.99
ARG DEBIAN_VERSION=13
ARG DEBIAN_CODENAME=trixie

# The full image, not -slim: the TLS crypto provider compiles some C.
FROM rust:${RUST_VERSION}-${DEBIAN_CODENAME} AS build
WORKDIR /src/agent
COPY agent/ ./
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/agent/target \
    cargo build --release --locked -p stit-connector -p stit-agent -p stit-sandbox \
 && install -d /out \
 && install -m 0755 target/release/stit-connector target/release/stit-agent target/release/stit-nethelper target/release/stit-watcher target/release/stit-sandbox /out/

# Same Debian release as the build stage: the binaries link the C library
# dynamically.
FROM debian:${DEBIAN_VERSION}-slim
# The same uid as in services.Dockerfile: certificates and keys written by the
# `stit` CLI of that image are read here.
RUN groupadd --gid 10001 stit \
 && useradd --uid 10001 --gid 10001 --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin stit \
 && install -d -o stit -g stit -m 0700 /etc/stit /var/lib/stit
COPY --from=build /out/ /usr/local/bin/
USER 10001:10001
WORKDIR /var/lib/stit
ENV STIT_LOG_LEVEL=info
CMD ["stit-connector", "--config", "/etc/stit/connector.json"]
