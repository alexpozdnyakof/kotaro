# Sandbox image for kotaro: tools for analysis plus the egress proxy binary.
# Build with `kotaro sandbox build` (or: docker build -t kotaro-sandbox -f docker/sandbox.Dockerfile .)

FROM rust:1-slim AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
RUN cargo build --release -p kotaro-egress

FROM debian:stable-slim
RUN apt-get update \
 && apt-get install -y --no-install-recommends \
      ca-certificates curl dnsutils git jq python3 python3-pip procps xxd \
 && rm -rf /var/lib/apt/lists/*
COPY --from=build /src/target/release/kotaro-egress /usr/local/bin/kotaro-egress
# Non-root by default; the run command also passes --user.
RUN useradd -m -u 1000 sandbox
USER 1000:1000
WORKDIR /work
