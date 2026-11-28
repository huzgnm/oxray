FROM rust:1-bookworm AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
COPY --from=builder /build/target/release/oxray /usr/local/bin/oxray
RUN mkdir -p /etc/oxray /usr/local/share/oxray
ENV XRAY_LOCATION_ASSET=/usr/local/share/oxray
ENTRYPOINT ["/usr/local/bin/oxray"]
CMD ["run", "-c", "/etc/oxray/config.json"]
