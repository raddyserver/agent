FROM --platform=$BUILDPLATFORM rust:1.94.0-bookworm AS builder
ARG BUILDARCH
ARG TARGETARCH
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN set -eux; \
    if [ -n "${TARGETARCH:-}" ] && [ -n "${BUILDARCH:-}" ] && [ "$TARGETARCH" != "$BUILDARCH" ] && [ "$TARGETARCH" = "arm64" ]; then \
      apt-get update && apt-get install -y --no-install-recommends gcc-aarch64-linux-gnu libc6-dev-arm64-cross && rm -rf /var/lib/apt/lists/*; \
      rustup target add aarch64-unknown-linux-gnu; \
      CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
      CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
      cargo build --locked --release --target aarch64-unknown-linux-gnu; \
      cp target/aarch64-unknown-linux-gnu/release/raddy-agent /tmp/raddy-agent; \
    else \
      cargo build --locked --release; \
      cp target/release/raddy-agent /tmp/raddy-agent; \
    fi

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates procps \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd --system raddy \
    && useradd --system --gid raddy --home-dir /nonexistent --shell /usr/sbin/nologin raddy \
    && mkdir -p /etc/raddy \
    && chown raddy:raddy /etc/raddy
COPY --from=builder /tmp/raddy-agent /usr/local/bin/raddy-agent
USER raddy:raddy
EXPOSE 8481
ENTRYPOINT ["/usr/local/bin/raddy-agent"]
