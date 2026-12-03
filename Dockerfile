# syntax=docker/dockerfile:1.7
# Builds the console, then the binaries with it embedded, then a small
# runtime image with OpenSSH's sftp-server for the sftp subsystem.

FROM node:22-bookworm-slim AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
RUN npm run build

FROM rust:1-trixie AS build
WORKDIR /src
RUN apt-get update && apt-get install -y --no-install-recommends pkg-config libssl-dev musl-tools && rm -rf /var/lib/apt/lists/*
COPY Cargo.toml Cargo.lock rust-toolchain.toml rustfmt.toml ./
# warp-dev-remote is dropped into other people's images, so it is static.
# After rust-toolchain.toml, so the target goes to the pinned toolchain.
RUN rustup target add "$(uname -m)-unknown-linux-musl"
COPY crates/ crates/
COPY --from=web /src/web/dist web/dist
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --release --workspace && \
    CC=musl-gcc cargo build --release -p warp-dev-remote --target "$(uname -m)-unknown-linux-musl" && \
    mkdir -p /out && cp target/release/warpd target/release/wctl target/release/wsh target/release/warp-operator /out/ && \
    cp "target/$(uname -m)-unknown-linux-musl/release/warp-dev-remote" /out/

# syncthing, for `wsh kube up`: the init container copies it and
# warp-dev-remote into the dev container. The version and digests are those pinned in
# crates/warp-dev/src/syncthing.rs.
FROM debian:trixie-slim AS syncthing
ARG TARGETARCH
ARG SYNCTHING_VERSION=2.1.6
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && rm -rf /var/lib/apt/lists/*
RUN set -eu; \
    case "$TARGETARCH" in \
      amd64) sum=524ef4e1df1850b719e2378c8369956f4e5f2ab9a46fdf7f45f2b925012147aa ;; \
      arm64) sum=f054de02462d5d58bd126908f2f92b63aba74f162a5be85e50e96d656e7db47d ;; \
      *) echo "no syncthing build for $TARGETARCH" >&2; exit 1 ;; \
    esac; \
    curl -fsSLo /tmp/syncthing.tar.gz "https://github.com/syncthing/syncthing/releases/download/v${SYNCTHING_VERSION}/syncthing-linux-${TARGETARCH}-v${SYNCTHING_VERSION}.tar.gz"; \
    echo "$sum  /tmp/syncthing.tar.gz" | sha256sum -c -; \
    tar -xzf /tmp/syncthing.tar.gz -C /tmp; \
    install -m 0755 /tmp/syncthing-linux-*/syncthing /usr/local/bin/syncthing

# wsh for people's own machines, offered by the console: empty unless the
# build passes --build-context downloads=<dir>, with them under
# <dir>/downloads (scripts/build-wsh.sh).
FROM debian:trixie-slim AS downloads
RUN mkdir /downloads

FROM debian:trixie-slim
ARG TARGETARCH
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates openssh-sftp-server openssh-client && rm -rf /var/lib/apt/lists/*
COPY --from=build /out/warpd /out/wctl /out/wsh /out/warp-operator /out/warp-dev-remote /usr/local/bin/
# This image's own wsh needs its glibc; a static one from downloads replaces it.
COPY --from=build /out/wsh /usr/share/warp/downloads/wsh-linux-${TARGETARCH}
COPY --from=downloads /downloads/ /usr/share/warp/downloads/
RUN cd /usr/share/warp/downloads && sha256sum wsh-* > SHA256SUMS
COPY --from=syncthing /usr/local/bin/syncthing /usr/local/bin/
COPY examples/warp.yaml /etc/warp/warp.yaml
VOLUME /var/lib/warp
# The proxy port is the only one clients need; 3025 is the auth service for the proxy and in-cluster callers.
EXPOSE 3080 3025
ENTRYPOINT ["warpd"]
CMD ["start", "--config", "/etc/warp/warp.yaml"]
