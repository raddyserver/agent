# syntax=docker/dockerfile:1
ARG RADDY_IMAGE=ghcr.io/raddyserver/raddy:v0.6.0-rc.15
FROM ${RADDY_IMAGE} AS raddy_bin

FROM --platform=$BUILDPLATFORM rust:1.94.0-bookworm AS builder
ARG BUILDARCH
ARG TARGETARCH
ARG GIT_COMMIT=unknown
ENV GIT_COMMIT=${GIT_COMMIT}
WORKDIR /build
COPY Cargo.toml Cargo.lock build.rs ./
COPY src ./src
RUN set -eux; \
    if [ -n "${TARGETARCH:-}" ] && [ -n "${BUILDARCH:-}" ] && [ "$TARGETARCH" != "$BUILDARCH" ]; then \
      case "$TARGETARCH" in \
        arm64) \
          apt-get update && apt-get install -y --no-install-recommends gcc-aarch64-linux-gnu libc6-dev-arm64-cross && rm -rf /var/lib/apt/lists/*; \
          rustup target add aarch64-unknown-linux-gnu; \
          CARGO_TARGET_AARCH64_UNKNOWN_LINUX_GNU_LINKER=aarch64-linux-gnu-gcc \
          CC_aarch64_unknown_linux_gnu=aarch64-linux-gnu-gcc \
          cargo build --locked --release --target aarch64-unknown-linux-gnu; \
          cp target/aarch64-unknown-linux-gnu/release/raddy-agent /tmp/raddy-agent \
          ;; \
        amd64) \
          apt-get update && apt-get install -y --no-install-recommends gcc-x86-64-linux-gnu libc6-dev-amd64-cross && rm -rf /var/lib/apt/lists/*; \
          rustup target add x86_64-unknown-linux-gnu; \
          CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_LINKER=x86_64-linux-gnu-gcc \
          CC_x86_64_unknown_linux_gnu=x86_64-linux-gnu-gcc \
          cargo build --locked --release --target x86_64-unknown-linux-gnu; \
          cp target/x86_64-unknown-linux-gnu/release/raddy-agent /tmp/raddy-agent \
          ;; \
        *) \
          echo "unsupported cross-compilation target: ${BUILDARCH} -> ${TARGETARCH}" >&2; \
          exit 1 \
          ;; \
      esac; \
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
    && install -d -o 10001 -g 10001 -m 0750 /etc/raddy /etc/raddy/managed \
    && printf ':80 {\n    respond "Hello world from Raddy!"\n}\n' > /etc/raddy/Raddyfile \
    && printf '{"sites":[{"hosts":["*"],"tls":false,"responses":[{"path":"/","status":200,"body":"Hello world from Raddy!"}]}]}\n' > /etc/raddy/raddy.json \
    && chown 10001:10001 /etc/raddy/Raddyfile /etc/raddy/raddy.json \
    && chmod 0644 /etc/raddy/Raddyfile /etc/raddy/raddy.json
COPY --from=builder /tmp/raddy-agent /usr/local/bin/raddy-agent
COPY --from=raddy_bin /usr/local/bin/raddy /usr/local/bin/raddy
USER 10001:10001
EXPOSE 8481
ENTRYPOINT ["/usr/local/bin/raddy-agent"]
