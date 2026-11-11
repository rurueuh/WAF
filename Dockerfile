FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY examples ./examples
RUN cargo build --release --locked -p waf-cli

FROM gcr.io/distroless/cc-debian12:nonroot
COPY --from=build /src/target/release/waf /usr/local/bin/waf
COPY rules /etc/waf/rules
EXPOSE 8080
USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/waf"]
CMD ["authz", "/etc/waf/rules", "--listen", "0.0.0.0:8080", "--log-format", "json"]
