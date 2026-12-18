# ---- build ----
FROM rust:1-slim-trixie AS build
WORKDIR /src

# Cache dependencies separately from source.
COPY Cargo.toml Cargo.lock ./
RUN mkdir src && echo 'fn main() {}' > src/main.rs \
    && cargo build --release \
    && rm -rf src target/release/deps/http_pot* target/release/http-pot

COPY migrations ./migrations
COPY src ./src
# touch: COPY keeps old mtimes, which would make cargo reuse the placeholder binary.
RUN touch src/main.rs && cargo build --release && strip target/release/http-pot

# ---- runtime ----
FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates curl \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --no-create-home pot
COPY --from=build /src/target/release/http-pot /usr/local/bin/http-pot
USER pot
EXPOSE 8080
ENTRYPOINT ["/usr/local/bin/http-pot"]
