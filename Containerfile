# SPDX-License-Identifier: MPL-2.0
# Multi-stage rootless OCI image for vaultwire-server.

FROM docker.io/library/rust:1.86-bookworm AS builder

WORKDIR /src

# Copy workspace manifests first for better layer caching.
COPY Cargo.toml Cargo.lock ./
COPY crates/vaultwire-core/Cargo.toml crates/vaultwire-core/Cargo.toml
COPY crates/vaultwire-db/Cargo.toml crates/vaultwire-db/Cargo.toml
COPY crates/vaultwire-server/Cargo.toml crates/vaultwire-server/Cargo.toml
COPY crates/vaultwire-client/Cargo.toml crates/vaultwire-client/Cargo.toml

# Copy workspace sources.
COPY crates/ crates/

# Build only the server binary in release mode.
RUN cargo build --release --locked -p vaultwire-server \
    && mkdir -p /tmp/data \
    && chown 65532:65532 /tmp/data

FROM gcr.io/distroless/cc-debian12:nonroot

LABEL org.opencontainers.image.title="Vaultwire Server" \
      org.opencontainers.image.description="Self-hosted zero-trust SSH-over-WebSockets file sharing server and Admin WebUI" \
      org.opencontainers.image.licenses="MPL-2.0" \
      org.opencontainers.image.source="https://github.com/Daniel-McLarty/vaultwire"

ENV VAULTWIRE_DATA_DIR=/data \
    VAULTWIRE_WS_BIND=0.0.0.0:4722 \
    VAULTWIRE_ADMIN_BIND=0.0.0.0:4780

COPY --from=builder /src/target/release/vaultwire-server /usr/local/bin/vaultwire-server
COPY --from=builder --chown=65532:65532 /tmp/data /data

VOLUME ["/data"]

EXPOSE 4722 4780

USER 65532:65532

ENTRYPOINT ["/usr/local/bin/vaultwire-server"]
