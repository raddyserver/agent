FROM --platform=$BUILDPLATFORM debian:bookworm-slim AS raddy-fetch
ARG RADDY_VERSION=v0.6.0-rc.11
ARG TARGETARCH
RUN set -eux; \
    apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/*; \
    arch="${TARGETARCH:-$(dpkg --print-architecture)}"; \
    curl -fsSL "https://github.com/raddyserver/raddy/releases/download/${RADDY_VERSION}/raddy-linux-${arch}.tar.gz" -o "/tmp/raddy-linux-${arch}.tar.gz"; \
    curl -fsSL "https://github.com/raddyserver/raddy/releases/download/${RADDY_VERSION}/SHA256SUMS" -o /tmp/SHA256SUMS; \
    (cd /tmp && grep "  raddy-linux-${arch}.tar.gz\$" SHA256SUMS | sha256sum -c -); \
    tar -xzf "/tmp/raddy-linux-${arch}.tar.gz" -C /tmp raddy; \
    chmod 0755 /tmp/raddy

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
    && groupadd --gid 10001 raddy \
    && useradd --uid 10001 --gid 10001 --home-dir /nonexistent --shell /usr/sbin/nologin raddy \
    && install -d -o 10001 -g 10001 -m 0755 /etc/raddy
COPY --from=builder /tmp/raddy-agent /usr/local/bin/raddy-agent
COPY --from=raddy-fetch /tmp/raddy /usr/local/bin/raddy
USER 10001:10001
EXPOSE 8481
ENTRYPOINT ["/usr/local/bin/raddy-agent"]
