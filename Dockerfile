# syntax=docker/dockerfile:1
# Base images are arguments so that a company mirror can stand in for them.
ARG NODE_IMAGE=node:24-alpine
ARG RUST_IMAGE=rust:1.97-trixie
ARG RUNTIME_IMAGE=gcr.io/distroless/cc-debian13:nonroot

FROM --platform=$BUILDPLATFORM ${NODE_IMAGE} AS console
WORKDIR /console
COPY console/package.json console/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY console/ ./
RUN npm run build

FROM ${RUST_IMAGE} AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates/ crates/
COPY --from=console /console/dist console/dist
RUN --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/src/target \
    cargo build --release --locked --bin kronborg && cp target/release/kronborg /kronborg && mkdir /data

FROM ${RUNTIME_IMAGE}
LABEL org.opencontainers.image.title="Kronborg" \
      org.opencontainers.image.description="MCP gateway that turns reviewed APIs into governed tools" \
      org.opencontainers.image.source="https://github.com/itguruhaseeb/toolgantry" \
      org.opencontainers.image.licenses="AGPL-3.0-only"
COPY --from=build /kronborg /usr/local/bin/kronborg
COPY --from=build --chown=65532:65532 --chmod=700 /data /data
COPY LICENSE /LICENSE
ENV KRONBORG_LISTEN=0.0.0.0:8080 KRONBORG_DATA_DIR=/data
USER 65532:65532
VOLUME /data
EXPOSE 8080
HEALTHCHECK --interval=10s --timeout=3s --start-period=10s CMD ["/usr/local/bin/kronborg", "healthcheck"]
ENTRYPOINT ["/usr/local/bin/kronborg"]
CMD ["serve"]
