FROM rust:1.94.0-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock* ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates procps && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/raddy-agent /usr/local/bin/raddy-agent
EXPOSE 2222
ENTRYPOINT ["/usr/local/bin/raddy-agent"]
