# syntax=docker/dockerfile:1

FROM rust:1.88-bookworm AS build
WORKDIR /src
COPY Cargo.toml ./
COPY src ./src
# Headless container build (--no-default-features omits local audio-player / ALSA deps)
RUN cargo build --release --no-default-features

FROM debian:bookworm-slim
RUN apt-get update \
  && apt-get install -y --no-install-recommends ca-certificates \
  && rm -rf /var/lib/apt/lists/* \
  && useradd --create-home --uid 10001 audible \
  && mkdir -p /home/audible/.audible \
  && chown -R audible:audible /home/audible/.audible

COPY --from=build /src/target/release/audible-mcp /usr/local/bin/audible-mcp

ENV HOME=/home/audible
ENV AUDIBLE_CONFIG_DIR=/home/audible/.audible

USER audible
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD ["/usr/local/bin/audible-mcp", "healthcheck", "--url", "http://127.0.0.1:8000/health"]

ENTRYPOINT ["audible-mcp"]
# Default to Streamable HTTP MCP server for Docker and Apple Container.
# Non-loopback bindings require MCP_API_KEY (or MCP_ALLOW_UNAUTHENTICATED=1 to opt in explicitly).
# Override for CLI or stdio: `docker run --rm audible-mcp doctor`
# or `docker run -i --rm audible-mcp serve --transport stdio`
CMD ["serve", "--transport", "http", "--host", "0.0.0.0", "--port", "8000"]
