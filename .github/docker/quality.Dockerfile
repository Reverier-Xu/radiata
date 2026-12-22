FROM rust:1.100.0-bookworm@sha256:75d26c23c24cc6ea1cdabf0714a6bff8fd7bf3248716043fd7ae86dac7f41b94

WORKDIR /workspace

RUN rustup component add clippy

COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY fuzz ./fuzz
COPY .github/docker/run-quality.sh /usr/local/bin/radiata-container-quality

ENV RUSTFLAGS="-Dwarnings"
ENV RUSTDOCFLAGS="-Dwarnings"

ENTRYPOINT ["/usr/local/bin/radiata-container-quality"]
