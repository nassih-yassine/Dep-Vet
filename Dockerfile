# syntax=docker/dockerfile:1
# Self-contained build: the image compiles Dep-Vet from the tagged source
# instead of expecting binaries copied into the build context.
FROM rust:1.100-bookworm@sha256:ee8a3230f0354f37138a93947f3e75893448215e160623e125340aa2da114b1d AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
# Cargo refuses to parse a manifest with no source target, which makes
# `cargo fetch` fail before the build layer can run.
COPY src ./src
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    cargo fetch --locked
COPY data ./data
# `src/branding.rs` includes `assets/banner.txt` at compile time.
COPY assets/banner.txt ./assets/banner.txt
RUN --mount=type=cache,target=/usr/local/cargo/registry \
    --mount=type=cache,target=/src/target \
    cargo build --locked --profile dist && \
    cp /src/target/dist/dep-vet /src/dep-vet-bin

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f
COPY --from=builder /src/dep-vet-bin /usr/local/bin/dep-vet

# The binary needs no HOME; this only gives it a writable cache directory.
ENV XDG_CACHE_HOME=/tmp/dep-vet-cache

WORKDIR /work
ENTRYPOINT ["dep-vet"]
