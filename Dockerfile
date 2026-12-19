FROM rust:1.100.1-slim@sha256:b8045c47a5ba54672e6385f68219693b246593369c73d6c77396e464aae9c128 AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY fuzz/Cargo.toml ./fuzz/Cargo.toml
COPY fuzz/fuzz_targets ./fuzz/fuzz_targets

RUN set -eu; \
    case "$(uname -m)" in \
      x86_64) target="x86_64-unknown-linux-musl" ;; \
      aarch64) target="aarch64-unknown-linux-musl" ;; \
      *) echo "unsupported architecture: $(uname -m)" >&2; exit 1 ;; \
    esac; \
    rustup target add "${target}"; \
    cargo build --release --locked --target "${target}" --bin nextcloud-share-proxy; \
    cp "target/${target}/release/nextcloud-share-proxy" /nextcloud-share-proxy; \
    ! readelf -l /nextcloud-share-proxy | grep -qw INTERP

FROM scratch

LABEL org.opencontainers.image.source="https://github.com/Semptic/nextcloud-share-proxy" \
      org.opencontainers.image.description="Read-only public share front for Nextcloud" \
      org.opencontainers.image.licenses="AGPL-3.0-or-later"

COPY --from=builder /nextcloud-share-proxy /nextcloud-share-proxy

USER 65532:65532
ENV NCSP_LISTEN=0.0.0.0:8081
EXPOSE 8081

ENTRYPOINT ["/nextcloud-share-proxy"]
